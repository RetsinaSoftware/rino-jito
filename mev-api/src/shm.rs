//! The two sealed memfd regions and the role-specific endpoints over them
//! (design 3.2, 4.1, 15.2).
//!
//! | Region | Validator | Runner |
//! |---|---|---|
//! | V | [`ValidatorRegion`]: created once, mapped read-write | read-only, via [`RunnerRegions`] |
//! | R | [`SessionRegion`]: one per attach, mapped read-only | read-write, via [`RunnerRegions`] |
//!
//! All shared memory is reached through the handle types in this module. A
//! handle is bound at construction to one mapping and to an offset range that
//! was checked against the validated [`Layout`], and it grants one
//! capability: a read-only handle has no store method, a writer's handle has
//! no load method. Ring data is only ever touched as aligned 64-bit words and
//! named control fields only at their declared width, so no location is
//! accessed at two widths.
//!
//! # No borrow of shared payload
//!
//! No `&[u8]`, `&T` or `&mut T` to shared bytes is ever formed, on either
//! side and for either region. Reads go word by word into private memory
//! ([`copy_out`]); what a consumer hands out borrows its private scratch, so
//! it stays unchanged whatever the peer does to the ring afterwards. Writes
//! are staged in private memory and stored word by word.
//!
//! # Loads from a read-only mapping
//!
//! The only operation performed on a `PROT_READ` mapping is a `Relaxed`
//! atomic load of exactly the field's declared width, 4 or 8 bytes. No store,
//! swap, compare-exchange or `fetch_*` is ever issued on such a mapping, and
//! no load with another ordering: `core::sync::atomic` only guarantees that
//! `Relaxed` loads of up to a target-specific size are implemented without
//! writing, and documents that size as 8 bytes on the targets admitted below.
//! Where the protocol needs a sequentially consistent load, the relaxed load
//! is bracketed by [`seq_cst_load_barrier`], the same barrier the heap cells
//! and the loom model use. The crate root additionally requires a 64-bit
//! little-endian target.
//!
//! # What the wire expresses and what this process can map
//!
//! The layout carries no maximum ring count or size. Limits that come from
//! this process rather than from the protocol are checked here and reported
//! as such: file sizes must fit `off_t`, mapping lengths must fit `usize` and
//! `isize` ([`ShmError::AddressSpace`]), and the per-ring bookkeeping is
//! allocated fallibly ([`ShmError::Alloc`]), on the runner only after the
//! sizes of the received files were verified against the layout, so that an
//! untrusted Welcome alone cannot drive an allocation.
//!
//! # Where the validator unmaps R
//!
//! Handles to R are used and dropped on commit threads, which must never pay
//! for an `munmap`. So the thread that creates a session keeps one reference
//! of its own to the mapping, and no handle's drop can be the last one. That
//! thread unmaps R in [`reclaim_session_mappings`] once all handles are gone.
//! If it exits earlier, it unmaps what is no longer shared and passes the rest
//! to a cleanup thread of this process. Neither publishing nor dropping a
//! handle does any extra work for this.
//!
//! # Where the validator releases R's memory
//!
//! R is allocated and touched by the validator, so its pages are charged to
//! the validator for as long as anyone holds the file: a runner or a helper
//! that outlives its session included. So the same management paths that
//! unmap R (design 23.2) then release every page of the file with
//! `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` and only then
//! close the validator's descriptor, which the creating thread's reference
//! keeps open until that moment. R carries no write seal, so the punch is
//! permitted, and its size seals keep the peer's mapping valid; a page the
//! peer touches afterwards is the peer's. This never happens while a
//! validator-side handle exists, and never to V. A kernel that refuses is
//! counted per [`ValidatorRegion`] ([`ValidatorRegion::release_report`]);
//! there is no other way of releasing.

use {
    crate::{
        access::{
            self, Load32, Load64, Store32, Store64, WordRead, WordWrite, seq_cst_load_barrier,
        },
        epoch::{
            EpochCells, EpochView, FeedConsumer, FeedPoll, TaggedTailReader, TaggedTailWriter,
        },
        futex,
        layout::{
            API_VERSION, HDR_DROPPED, HDR_EPOCH_GEN, HDR_EPOCH_START_HEAD, HDR_EPOCH_START_SEQ,
            HDR_HEAD, HDR_NEXT_SEQ, INJECT_MAX_RECORD_BYTES, InjectLimits, LAYOUT_VERSION, Layout,
            LayoutConfig, LayoutError, Limits, MAGIC, QUERY_REQ_MAX_RECORD_BYTES,
            QueryRequestLimits, R_FEED_PARKED, R_HEARTBEAT, R_INJECT_WAKE_SEQ, R_RUNNER_READY,
            SLOT_TAIL, TAGGED_GENERATION, TAGGED_TAIL, V_API_VERSION, V_DROPPED_EVENTS_CONTENTION,
            V_DROPPED_NO_RING, V_FEED_WAKE_SEQ, V_GENERATION, V_INJECT_PARKED, V_INJECT_TAIL,
            V_LAYOUT_VERSION, V_MAGIC, V_MIRROR_CLOCK_NS, V_QUERY_REQ_TAIL, V_RINGS_HIGH_WATERMARK,
            V_VALIDATOR_STATE, WelcomeLayout, effective_max_record,
        },
        park::{WaitOutcome, WaitWord, WakeWord},
        ring::{
            ConfigError, Consumer, ConsumerCells, Fault, HEADER_BYTES, KindLimits, Mode, PlainTail,
            Producer, ProducerCells, ProducerError, Reservation, TailSource, UniformLimit,
        },
    },
    core::{
        ffi::CStr,
        ptr::NonNull,
        sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    std::{
        cell::RefCell,
        os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
        thread,
        time::Duration,
    },
};

// The 64-bit architectures for which `core::sync::atomic` documents that
// relaxed atomic loads of up to 8 bytes are valid on read-only memory and
// that have a little-endian Linux target (the crate root requires 64-bit
// little-endian). `sparc64` and `s390x` are in the documented list as well
// but are big-endian only.
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "loongarch64",
    target_arch = "mips64",
    target_arch = "mips64r6",
    target_arch = "powerpc64",
    target_arch = "riscv64",
)))]
compile_error!(
    "mev-api shared memory needs a target whose relaxed 8-byte atomic loads are documented as \
     valid on read-only memory: x86_64, aarch64, loongarch64, mips64, mips64r6, powerpc64 or \
     riscv64"
);

/// `runner_ready` values (design 15.2).
const RUNNER_READY_PENDING: u32 = 0;
const RUNNER_READY_READY: u32 = 1;

/// Seals on both regions.
const BASE_SEALS: libc::c_int = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
/// Seals on V: the runner can never obtain a writable mapping.
const V_SEALS: libc::c_int = BASE_SEALS | libc::F_SEAL_FUTURE_WRITE;
const WRITE_SEALS: libc::c_int = libc::F_SEAL_WRITE | libc::F_SEAL_FUTURE_WRITE;
const PREFAULT_STEP: usize = 4096;
/// Calls of `fallocate` before a run of `EINTR` fails the session.
const ALLOCATE_ATTEMPTS: u32 = 16;
/// How often the cleanup thread looks at the mappings it holds. It sleeps
/// without a timeout while it holds none.
const ORPHAN_POLL: Duration = Duration::from_millis(100);
/// `get_mempolicy` flag: report the nodes the calling thread may allocate
/// on (`<linux/mempolicy.h>`; `libc` does not define it).
const MPOL_F_MEMS_ALLOWED: libc::c_ulong = 1 << 2;
/// Words of the node mask of the feed memory policy (design 29.1): 4096
/// bytes, 32,768 node ids. That is the largest mask the kernel takes on a
/// 4 KiB-page host: `get_nodes` refuses more than `PAGE_SIZE * 8` bits and
/// `copy_nodes_to_user` more than `PAGE_SIZE` bytes, and no node id is
/// outside it. Used only while a region is created.
const NODE_MASK_WORDS: usize = 512;
const _: () = assert!(core::mem::size_of::<[libc::c_ulong; NODE_MASK_WORDS]>() == 4096);
/// `maxnode` for that mask: the kernel uses one bit fewer than it is told
/// (`get_nodes` decrements it, `copy_nodes_to_user` copies `maxnode - 1`
/// bits), so this is the mask's 32,768 bits plus one.
const NODE_MASK_MAXNODE: libc::c_ulong = 32_769;

/// Failure to create, validate or hand out part of a region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShmError {
    Layout(LayoutError),
    Ring(ConfigError),
    /// A system call failed.
    Os {
        op: &'static str,
        errno: i32,
    },
    /// The fd does not carry the required seals, or carries a forbidden one.
    Seals {
        have: i32,
        want: i32,
    },
    /// The fd's size is not the size the layout requires.
    Size {
        have: u64,
        want: u64,
    },
    /// The seals were reported but a writable mapping of V was still granted.
    SealSelfTest,
    /// V does not start with the expected magic and versions.
    Control,
    /// The ring id is out of range.
    RingId,
    /// This endpoint was already handed out.
    Taken,
    /// Generation 0 is not a session.
    Generation,
    /// An offset derived from the layout does not fit the mapping.
    Internal,
    /// A valid layout that this process cannot map: a length does not fit
    /// `usize`/`isize`. A limit of this host, not of the protocol.
    AddressSpace,
    /// Private bookkeeping for the rings could not be allocated. A limit of
    /// this host, not of the protocol.
    Alloc,
    /// The effective maximum record length of this ring, `min(budget,
    /// capacity / 4)` rounded down to 16, is below one record header, so the
    /// ring can carry nothing and no endpoint is created for it. The layout
    /// and every other ring remain usable.
    NoRecordFits {
        max_record_bytes: u32,
    },
    /// A word written by the peer holds a value its field does not define.
    PeerValue {
        field: &'static str,
        value: u64,
    },
}

impl From<LayoutError> for ShmError {
    fn from(error: LayoutError) -> Self {
        Self::Layout(error)
    }
}

impl From<ConfigError> for ShmError {
    fn from(error: ConfigError) -> Self {
        Self::Ring(error)
    }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn os_error(op: &'static str) -> ShmError {
    ShmError::Os {
        op,
        errno: last_errno(),
    }
}

/// Copies `dst.len()` words starting at word `start` of `src` into private
/// memory with relaxed atomic word loads. Returns `false` when the range is
/// outside `src`; nothing outside the handle's own data area can be reached.
pub fn copy_out<R: WordRead + ?Sized>(src: &R, start: usize, dst: &mut [u64]) -> bool {
    src.copy_out(start, dst)
}

/// One `MAP_SHARED` mapping. Owns the address range; every access is an
/// atomic operation at a bounds- and alignment-checked offset.
struct Mapping {
    base: NonNull<u8>,
    len: usize,
    writable: bool,
    /// Told which thread unmapped this mapping and what `munmap` returned.
    #[cfg(test)]
    unmap_report: std::sync::OnceLock<std::sync::mpsc::Sender<(libc::pid_t, libc::c_int)>>,
}

// SAFETY: the mapping is plain shared memory that is only accessed through
// atomic operations, which are safe from any thread.
unsafe impl Send for Mapping {}
// SAFETY: as above.
unsafe impl Sync for Mapping {}

impl Mapping {
    /// Maps `fd` with its final protection: read-write if `writable`, else
    /// read-only. Every peer's mapping, and the seal self-test, is made so.
    fn new(fd: BorrowedFd<'_>, len: u64, writable: bool) -> Result<Arc<Self>, ShmError> {
        Self::map(fd, len, Self::prot(writable), writable).map(Arc::new)
    }

    /// The protection a mapping that is `writable` (or not) is used with.
    fn prot(writable: bool) -> libc::c_int {
        if writable {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        }
    }

    /// Maps `fd` with `prot`, for a mapping later used as `writable`. Only
    /// [`Self::new`] and [`reserved::Reserved`] call this.
    fn map(
        fd: BorrowedFd<'_>,
        len: u64,
        prot: libc::c_int,
        writable: bool,
    ) -> Result<Self, ShmError> {
        // A mapping is an allocation: its length must fit `usize` and must
        // not exceed `isize::MAX`.
        let len = usize::try_from(len).map_err(|_| ShmError::AddressSpace)?;
        isize::try_from(len).map_err(|_| ShmError::AddressSpace)?;
        if len == 0 {
            return Err(ShmError::Internal);
        }
        // SAFETY: a new mapping at an address chosen by the kernel; no
        // existing memory is affected.
        let address = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(os_error("mmap"));
        }
        let base = NonNull::new(address.cast::<u8>()).ok_or(ShmError::Internal)?;
        Ok(Self {
            base,
            len,
            writable,
            #[cfg(test)]
            unmap_report: std::sync::OnceLock::new(),
        })
    }

    /// Pointer to a `T`-sized, `T`-aligned cell at `offset`, if in bounds.
    /// The mapping is page-aligned, so offset alignment is cell alignment.
    fn cell<T>(&self, offset: usize) -> Option<*const T> {
        let size = core::mem::size_of::<T>();
        if size == 0 || !offset.is_multiple_of(size) {
            return None;
        }
        let end = offset.checked_add(size)?;
        if end > self.len {
            return None;
        }
        Some(
            self.base
                .as_ptr()
                .wrapping_add(offset)
                .cast::<T>()
                .cast_const(),
        )
    }

    /// Raw pointer to the data-area word at byte `offset`, for the span
    /// loops. Never dereferenced here; the caller has validated, once at
    /// construction, that the offset is 8-aligned and its whole area lies
    /// inside this mapping (`data_range`).
    fn data_words(&self, offset: usize) -> *const AtomicU64 {
        self.base
            .as_ptr()
            .wrapping_add(offset)
            .cast::<AtomicU64>()
            .cast_const()
    }

    fn load64(&self, offset: usize) -> Option<u64> {
        let cell = self.cell::<AtomicU64>(offset)?;
        // SAFETY: `cell` is in bounds of the live mapping and aligned. A
        // relaxed 8-byte atomic load is valid on a read-only mapping on the
        // supported targets and never races as a non-atomic access.
        Some(unsafe { (*cell).load(Ordering::Relaxed) })
    }

    fn load32(&self, offset: usize) -> Option<u32> {
        let cell = self.cell::<AtomicU32>(offset)?;
        // SAFETY: as in `load64`, for a 4-byte load.
        Some(unsafe { (*cell).load(Ordering::Relaxed) })
    }

    fn store64(&self, offset: usize, value: u64, order: Ordering) -> bool {
        if !self.writable {
            return false;
        }
        let Some(cell) = self.cell::<AtomicU64>(offset) else {
            return false;
        };
        // SAFETY: `cell` is in bounds of the live, writable mapping and
        // aligned.
        unsafe { (*cell).store(value, order) };
        true
    }

    fn store32(&self, offset: usize, value: u32, order: Ordering) -> bool {
        if !self.writable {
            return false;
        }
        let Some(cell) = self.cell::<AtomicU32>(offset) else {
            return false;
        };
        // SAFETY: as in `store64`.
        unsafe { (*cell).store(value, order) };
        true
    }

    fn bump32(&self, offset: usize) -> bool {
        if !self.writable {
            return false;
        }
        let Some(cell) = self.cell::<AtomicU32>(offset) else {
            return false;
        };
        // SAFETY: as in `store64`.
        unsafe { (*cell).fetch_add(1, Ordering::SeqCst) };
        true
    }

    /// Write-touches every page so later stores do not fault.
    fn prefault(&self) -> bool {
        (0..self.len)
            .step_by(PREFAULT_STEP)
            .all(|offset| self.store64(offset, 0, Ordering::Relaxed))
    }

    /// Read-touches every page so later loads do not fault. Works on a
    /// read-only mapping.
    fn read_touch(&self) -> bool {
        let mut seen = 0u64;
        for offset in (0..self.len).step_by(PREFAULT_STEP) {
            let Some(word) = self.load64(offset) else {
                return false;
            };
            seen |= word;
        }
        // Uses the values, so the loads cannot be optimised away.
        core::hint::black_box(seen);
        true
    }

    /// Best effort; returns the errno on failure.
    fn mlock(&self) -> Option<i32> {
        // SAFETY: the range is exactly this live mapping.
        let result = unsafe { libc::mlock(self.base.as_ptr().cast_const().cast(), self.len) };
        (result != 0).then(last_errno)
    }
}

/// What became of the feed memory policy (design 29.1, 29.2) on one region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumaPolicy {
    /// Not attempted: the region was created without it. No call was made.
    Off,
    /// The mapping is bound to the nodes the creating thread may use.
    Applied,
    /// The creating thread has a memory policy of its own (anything but
    /// `MPOL_DEFAULT`, flags included), so nothing was bound and the region
    /// follows that policy, as with [`Self::Off`] (design 29.2). Not a
    /// failure.
    Inherited,
    /// `get_mempolicy` or `mbind` failed with `errno` (not `ENOSYS`), or
    /// the allowed mask was empty (`EINVAL`, `mbind` not called), or the
    /// `mprotect` that makes a bound mapping usable failed with `errno`
    /// (any, `ENOSYS` included). The region is used without the policy:
    /// after a refused `mbind` or `mprotect` it is made again, directly, on
    /// a fresh file (design 29.2 item 4).
    Refused { errno: i32 },
    /// The kernel has no memory policy calls (`ENOSYS`). The region is used
    /// without the policy.
    Unsupported,
}

impl NumaPolicy {
    fn of_errno(errno: i32) -> Self {
        if errno == libc::ENOSYS {
            Self::Unsupported
        } else {
            Self::Refused { errno }
        }
    }

    /// The errno of a policy that did not take effect: the refused call's,
    /// or `ENOSYS`.
    pub fn errno(self) -> Option<i32> {
        match self {
            Self::Off | Self::Applied | Self::Inherited => None,
            Self::Refused { errno } => Some(errno),
            Self::Unsupported => Some(libc::ENOSYS),
        }
    }

    /// The policy was attempted and did not take effect.
    pub fn failed(self) -> bool {
        self.errno().is_some()
    }
}

/// The region a [`NumaPolicy`] outcome belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyRegion {
    V,
    /// The R of this generation.
    R {
        generation: u64,
    },
}

/// The feed memory policy of one [`ValidatorRegion`] and its sessions
/// (design 29.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumaPolicyReport {
    /// The outcome on V, as kept: an abandoned huge-page attempt does not
    /// count. [`NumaPolicy::Off`] when the region was created without the
    /// policy.
    pub v: NumaPolicy,
    /// The first region, V or an R, on which the policy was attempted and
    /// did not take effect, with its outcome. Set once and never changed,
    /// also when the creation of that R failed afterwards.
    pub first_failure: Option<(PolicyRegion, NumaPolicy)>,
    /// V as kept, or an R that was created, is [`NumaPolicy::Inherited`].
    /// Set once and never cleared, also when a later R, created by a thread
    /// under the default policy, was bound.
    pub inherited: bool,
}

impl NumaPolicyReport {
    /// The outcome to report: the first failure's, else
    /// [`NumaPolicy::Inherited`] if any region inherited, else V's.
    pub fn outcome(&self) -> NumaPolicy {
        match self.first_failure {
            Some((_, outcome)) => outcome,
            None if self.inherited => NumaPolicy::Inherited,
            None => self.v,
        }
    }
}

mod reserved;
#[cfg(test)]
use reserved::Reserved;
#[cfg(any(test, feature = "dev-context-only-utils"))]
mod policy_filter;
#[cfg(any(test, feature = "dev-context-only-utils"))]
pub use policy_filter::{PolicyCall, ProtectCall, filter_feed_calls, filter_numa_policy_calls};
#[cfg(test)]
mod numa_tests;

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the range is exactly the mapping created in `new`, and no
        // handle outlives the `Arc` that owns it.
        let result = unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
        #[cfg(test)]
        if let Some(report) = self.unmap_report.get() {
            // SAFETY: `gettid` has no preconditions.
            let _ = report.send((unsafe { libc::gettid() }, result));
        }
        #[cfg(not(test))]
        let _ = result;
    }
}

/// What became of the memory of the regions R of one [`ValidatorRegion`]
/// once the validator was done with them (design 23.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReleaseReport {
    /// Regions R whose pages were released (the hole punch succeeded).
    pub released: u64,
    /// Regions R whose pages could not be released. Never decreases: their
    /// descriptors are closed, so the memory stays charged to this process
    /// for as long as a peer holds the file.
    pub unreleased: u64,
    /// errno of the latest failed release.
    pub last_errno: Option<i32>,
}

/// Why [`ValidatorRegion::admit_session`] created no session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionRefusal {
    /// The limit of sessions whose memory could not be released is
    /// reached (design 23.2); the account as it was compared.
    Unreleased(ReleaseReport),
    /// R could not be created.
    Shm(ShmError),
}

/// What [`ValidatorRegion::admit_session`] did.
pub struct SessionAdmission {
    /// Regions R of the calling thread retired by the admission's reclaim,
    /// as [`reclaim_session_mappings`] counts them.
    pub reclaimed: usize,
    pub outcome: Result<SessionRegion, SessionRefusal>,
}

/// The release counts of one [`ValidatorRegion`], shared with every pin of
/// its sessions, so that a release on any management path (the creating
/// thread's reclaim, its exit, the cleanup thread) is accounted.
#[derive(Debug, Default)]
struct ReleaseLedger {
    released: AtomicU64,
    unreleased: AtomicU64,
    /// errno of the latest failure; 0: none yet.
    last_errno: AtomicU32,
    /// Releases still to fail with this errno instead of calling the
    /// kernel: `(count, errno)`.
    #[cfg(any(test, feature = "dev-context-only-utils"))]
    fail_next: Mutex<(u32, i32)>,
    /// Creations of an R still to fail before anything is prepared
    /// ([`ValidatorRegion::fail_next_creates`]). Kept here beside the other
    /// injected failure of the region; it is not part of the account.
    #[cfg(any(test, feature = "dev-context-only-utils"))]
    fail_creates: AtomicU32,
}

impl ReleaseLedger {
    /// Cold: once per retired R.
    fn record(&self, result: Result<(), i32>) {
        match result {
            Ok(()) => {
                self.released.fetch_add(1, Ordering::Release);
            }
            Err(errno) => {
                // The errno is stored before the count is published
                // (`Release`), and `report` acquires the count before it
                // reads the errno: a reader that sees a failure counted
                // also sees an errno of that failure or of a later one.
                self.last_errno
                    .store(errno.unsigned_abs().max(1), Ordering::Release);
                self.unreleased.fetch_add(1, Ordering::Release);
            }
        }
    }

    fn report(&self) -> ReleaseReport {
        let unreleased = self.unreleased.load(Ordering::Acquire);
        let errno = self.last_errno.load(Ordering::Acquire);
        ReleaseReport {
            released: self.released.load(Ordering::Acquire),
            unreleased,
            // Only ever reported with a failure counted.
            last_errno: (unreleased != 0 && errno != 0)
                .then(|| i32::try_from(errno).unwrap_or(i32::MAX)),
        }
    }

    /// A pending injected failure, if any.
    #[cfg(any(test, feature = "dev-context-only-utils"))]
    fn injected(&self) -> Option<i32> {
        let mut pending = self
            .fail_next
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let left = pending.0.checked_sub(1)?;
        pending.0 = left;
        Some(pending.1)
    }
}

/// Releases every page of the file behind `fd`, whose size must be `bytes`,
/// keeping its size: `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`
/// over the whole of it. R carries no write seal, so this is permitted; its
/// size seals keep a peer's mapping valid, and a page the peer touches
/// afterwards is the peer's.
fn punch_all(fd: BorrowedFd<'_>, bytes: u64) -> Result<(), i32> {
    let errno_of = |error: ShmError| match error {
        ShmError::Os { errno, .. } => errno,
        _ => libc::EINVAL,
    };
    // The length punched is the length the file really has.
    let len = file_len(fd).map_err(errno_of)?;
    if len == 0 || len != bytes {
        return Err(libc::EINVAL);
    }
    let len = libc::off_t::try_from(len).map_err(|_| libc::EOVERFLOW)?;
    retry_interrupted(|| {
        // SAFETY: plain system call on a descriptor we hold.
        let result = unsafe {
            libc::fallocate(
                fd.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                0,
                len,
            )
        };
        if result != 0 {
            return Err(last_errno());
        }
        Ok(())
    })
}

/// The validator's hold on one region R: a reference to its mapping, so that
/// dropping a handle elsewhere never unmaps, and to its descriptor, so that
/// the pages can be released after the last reader has left.
struct SessionPin {
    /// The session R was created for.
    generation: u64,
    mapping: Arc<Mapping>,
    /// Shared with the [`SessionRegion`] only, which also holds `mapping`:
    /// once `mapping` is unshared, this is the last local descriptor.
    fd: Arc<OwnedFd>,
    bytes: u64,
    ledger: Arc<ReleaseLedger>,
}

impl SessionPin {
    /// Whether a [`SessionRegion`] or a handle still refers to the mapping.
    /// No `Weak` of a mapping exists, so once this is false nothing can
    /// reach it any more.
    fn shared(&self) -> bool {
        Arc::strong_count(&self.mapping) > 1
    }

    /// Retires an unshared R (design 23.2), in this order: unmap (which
    /// also unlocks the pages), release every page of the file, close the
    /// descriptor. A failed release is recorded in the region's ledger and
    /// the descriptor is closed all the same.
    fn release(self) {
        let Self {
            generation: _,
            mapping,
            fd,
            bytes,
            ledger,
        } = self;
        drop(mapping);
        #[cfg(any(test, feature = "dev-context-only-utils"))]
        let injected = ledger.injected();
        #[cfg(not(any(test, feature = "dev-context-only-utils")))]
        let injected: Option<i32> = None;
        let result = match injected {
            Some(errno) => Err(errno),
            None => punch_all(fd.as_fd(), bytes),
        };
        ledger.record(result);
        drop(fd);
    }
}

/// The validator's regions R created by one thread.
struct SessionPins {
    mappings: Vec<SessionPin>,
    /// Takes over the mappings still shared when the thread exits. Its
    /// cleanup thread is running.
    orphans: &'static Orphans,
}

impl Drop for SessionPins {
    fn drop(&mut self) {
        drop_unshared(&mut self.mappings);
        if !self.mappings.is_empty() {
            self.orphans.lock().pending.append(&mut self.mappings);
            self.orphans.arrived.notify_one();
        }
    }
}

thread_local! {
    static SESSION_PINS: RefCell<Option<SessionPins>> = const { RefCell::new(None) };
}

/// Retires the regions nothing else refers to ([`SessionPin::release`]:
/// unmapped, pages released, descriptor closed); returns how many.
fn drop_unshared(pins: &mut Vec<SessionPin>) -> usize {
    let mut retired = 0usize;
    let mut index = 0usize;
    while let Some(pin) = pins.get(index) {
        if pin.shared() {
            index = index.saturating_add(1);
        } else {
            // The last one takes its place and is looked at next.
            pins.swap_remove(index).release();
            retired = retired.saturating_add(1);
        }
    }
    retired
}

/// Retires every region R that was created by the calling thread
/// ([`ValidatorRegion::new_session`]) and whose [`SessionRegion`] and handles
/// have all been dropped: it is unmapped, the pages of its file are released
/// (design 23.2; the outcome is in [`ValidatorRegion::release_report`]) and
/// its descriptor is closed. Returns how many were unmapped, whether or not
/// their pages could be released. Regions created by other threads are not
/// touched.
///
/// The session thread calls this periodically. Never call it, or
/// `new_session`, on a commit thread.
pub fn reclaim_session_mappings() -> usize {
    SESSION_PINS
        .try_with(|pins| match pins.try_borrow_mut() {
            Ok(mut pins) => pins
                .as_mut()
                .map_or(0, |pins| drop_unshared(&mut pins.mappings)),
            Err(_) => 0,
        })
        .unwrap_or(0)
}

/// Makes the calling thread the owner of the region R of `pin`. The cleanup
/// thread exists before the first region is owned, so a thread exit cannot
/// fail to hand over.
fn pin_session_mapping(pin: SessionPin) -> Result<(), ShmError> {
    SESSION_PINS
        .try_with(|pins| {
            let mut pins = pins.try_borrow_mut().map_err(|_| ShmError::Internal)?;
            let pins = match &mut *pins {
                Some(pins) => pins,
                none => none.insert(SessionPins {
                    mappings: Vec::new(),
                    orphans: orphan_queue()?,
                }),
            };
            pins.mappings.try_reserve(1).map_err(|_| ShmError::Alloc)?;
            pins.mappings.push(pin);
            Ok(())
        })
        // The thread is already exiting.
        .map_err(|_| ShmError::Internal)?
}

/// R mappings whose creating thread exited while they were still shared, on
/// their way to the process's one cleanup thread. Only management paths take
/// the lock.
struct Orphans {
    queue: Mutex<OrphanQueue>,
    arrived: Condvar,
}

struct OrphanQueue {
    cleanup_started: bool,
    pending: Vec<SessionPin>,
}

static ORPHANS: Orphans = Orphans {
    queue: Mutex::new(OrphanQueue {
        cleanup_started: false,
        pending: Vec::new(),
    }),
    arrived: Condvar::new(),
};

impl Orphans {
    fn lock(&self) -> MutexGuard<'_, OrphanQueue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Body of the cleanup thread. It takes over what is pending and
    /// retires, without holding the lock, what is no longer shared.
    fn reclaim(&self) -> ! {
        let mut held = Vec::new();
        loop {
            let mut queue = self.lock();
            if held.is_empty() {
                queue = self
                    .arrived
                    .wait_while(queue, |queue| queue.pending.is_empty())
                    .unwrap_or_else(PoisonError::into_inner);
            } else if queue.pending.is_empty() {
                queue = self
                    .arrived
                    .wait_timeout(queue, ORPHAN_POLL)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            held.append(&mut queue.pending);
            drop(queue);
            drop_unshared(&mut held);
        }
    }
}

/// The orphan queue, with its cleanup thread started on first use. A failed
/// start is tried again by the next call.
fn orphan_queue() -> Result<&'static Orphans, ShmError> {
    let mut queue = ORPHANS.lock();
    if !queue.cleanup_started {
        thread::Builder::new()
            .name("mevReclaim".to_string())
            .spawn(|| ORPHANS.reclaim())
            .map_err(|error| ShmError::Os {
                op: "thread spawn",
                errno: error.raw_os_error().unwrap_or(0),
            })?;
        queue.cleanup_started = true;
    }
    Ok(&ORPHANS)
}

fn to_offset(offset: u64) -> Option<usize> {
    usize::try_from(offset).ok()
}

/// Read-only named 64-bit word.
pub struct RoU64 {
    map: Arc<Mapping>,
    offset: usize,
}

impl RoU64 {
    fn new(map: &Arc<Mapping>, offset: u64) -> Result<Self, ShmError> {
        let offset = to_offset(offset).ok_or(ShmError::Internal)?;
        map.cell::<AtomicU64>(offset).ok_or(ShmError::Internal)?;
        Ok(Self {
            map: Arc::clone(map),
            offset,
        })
    }
}

impl Load64 for RoU64 {
    fn load_seq_cst(&self) -> u64 {
        seq_cst_load_barrier();
        let value = self.map.load64(self.offset).unwrap_or(0);
        seq_cst_load_barrier();
        value
    }

    fn load_relaxed(&self) -> u64 {
        self.map.load64(self.offset).unwrap_or(0)
    }
}

/// Write-only named 64-bit word in a region this side owns.
pub struct RwU64 {
    map: Arc<Mapping>,
    offset: usize,
}

impl RwU64 {
    fn new(map: &Arc<Mapping>, offset: u64) -> Result<Self, ShmError> {
        let offset = to_offset(offset).ok_or(ShmError::Internal)?;
        if !map.writable {
            return Err(ShmError::Internal);
        }
        map.cell::<AtomicU64>(offset).ok_or(ShmError::Internal)?;
        Ok(Self {
            map: Arc::clone(map),
            offset,
        })
    }
}

impl Store64 for RwU64 {
    fn store_seq_cst(&self, value: u64) {
        self.map.store64(self.offset, value, Ordering::SeqCst);
    }

    fn store_relaxed(&self, value: u64) {
        self.map.store64(self.offset, value, Ordering::Relaxed);
    }
}

/// Read-only named 32-bit word.
pub struct RoU32 {
    map: Arc<Mapping>,
    offset: usize,
}

impl RoU32 {
    fn new(map: &Arc<Mapping>, offset: u64) -> Result<Self, ShmError> {
        let offset = to_offset(offset).ok_or(ShmError::Internal)?;
        map.cell::<AtomicU32>(offset).ok_or(ShmError::Internal)?;
        Ok(Self {
            map: Arc::clone(map),
            offset,
        })
    }
}

impl Load32 for RoU32 {
    fn load_seq_cst(&self) -> u32 {
        seq_cst_load_barrier();
        let value = self.map.load32(self.offset).unwrap_or(0);
        seq_cst_load_barrier();
        value
    }
}

/// Write-only named 32-bit word in a region this side owns.
pub struct RwU32 {
    map: Arc<Mapping>,
    offset: usize,
}

impl RwU32 {
    fn new(map: &Arc<Mapping>, offset: u64) -> Result<Self, ShmError> {
        let offset = to_offset(offset).ok_or(ShmError::Internal)?;
        if !map.writable {
            return Err(ShmError::Internal);
        }
        map.cell::<AtomicU32>(offset).ok_or(ShmError::Internal)?;
        Ok(Self {
            map: Arc::clone(map),
            offset,
        })
    }
}

impl Store32 for RwU32 {
    fn store_seq_cst(&self, value: u32) {
        self.map.store32(self.offset, value, Ordering::SeqCst);
    }
}

/// The futex word of one direction, on the side that owns and changes it.
/// The owner's `fetch_add` is the one read-modify-write on shared memory; it
/// only ever reads back what this side wrote, because the peer's mapping of
/// the word is read-only.
pub struct WakeCell {
    map: Arc<Mapping>,
    offset: usize,
    /// Whether a notification wakes every waiter. Set for the feed word,
    /// which runners of replaced sessions can still be sleeping on.
    broadcast: bool,
}

impl WakeCell {
    fn new(map: &Arc<Mapping>, offset: u64) -> Result<Self, ShmError> {
        let offset = to_offset(offset).ok_or(ShmError::Internal)?;
        if !map.writable {
            return Err(ShmError::Internal);
        }
        map.cell::<AtomicU32>(offset).ok_or(ShmError::Internal)?;
        Ok(Self {
            map: Arc::clone(map),
            offset,
            broadcast: false,
        })
    }

    fn new_broadcast(map: &Arc<Mapping>, offset: u64) -> Result<Self, ShmError> {
        Ok(Self {
            broadcast: true,
            ..Self::new(map, offset)?
        })
    }
}

impl WakeWord for WakeCell {
    fn bump(&self) {
        self.map.bump32(self.offset);
    }

    fn wake(&self, count: u32) -> Result<u32, i32> {
        let Some(word) = self.map.cell::<u32>(self.offset) else {
            return Err(libc::EFAULT);
        };
        // SAFETY: `word` is an aligned `u32` inside the mapping this handle
        // keeps alive.
        unsafe { futex::wake(word, count) }
    }

    fn notify(&self) -> Result<u32, i32> {
        // The kernel's count is a C `int`.
        self.wake(if self.broadcast {
            i32::MAX.unsigned_abs()
        } else {
            1
        })
    }
}

/// The futex word of one direction, on the side that sleeps on it. The word
/// is in the peer's region, mapped read-only here; `FUTEX_WAIT` only reads.
pub struct WaitCell {
    map: Arc<Mapping>,
    offset: usize,
}

impl WaitCell {
    fn new(map: &Arc<Mapping>, offset: u64) -> Result<Self, ShmError> {
        let offset = to_offset(offset).ok_or(ShmError::Internal)?;
        map.cell::<AtomicU32>(offset).ok_or(ShmError::Internal)?;
        Ok(Self {
            map: Arc::clone(map),
            offset,
        })
    }
}

impl WaitWord for WaitCell {
    fn snapshot(&self) -> u32 {
        seq_cst_load_barrier();
        let value = self.map.load32(self.offset).unwrap_or(0);
        seq_cst_load_barrier();
        value
    }

    fn wait(&self, expected: u32, timeout_ns: u64) -> WaitOutcome {
        let Some(word) = self.map.cell::<u32>(self.offset) else {
            return WaitOutcome::Error(libc::EFAULT);
        };
        // SAFETY: `word` is an aligned `u32` inside the mapping this handle
        // keeps alive; the kernel only reads it.
        unsafe { futex::wait(word, expected, timeout_ns) }
    }
}

fn data_range(map: &Mapping, offset: u64, bytes: u64) -> Result<(usize, usize), ShmError> {
    let offset = to_offset(offset).ok_or(ShmError::Internal)?;
    let bytes = to_offset(bytes).ok_or(ShmError::Internal)?;
    let end = offset.checked_add(bytes).ok_or(ShmError::Internal)?;
    if !offset.is_multiple_of(8) || !bytes.is_multiple_of(8) || end > map.len {
        return Err(ShmError::Internal);
    }
    Ok((offset, bytes / 8))
}

/// Read-only data area of one ring.
pub struct RoWords {
    map: Arc<Mapping>,
    offset: usize,
    words: usize,
}

impl RoWords {
    fn new(map: &Arc<Mapping>, offset: u64, bytes: u64) -> Result<Self, ShmError> {
        let (offset, words) = data_range(map, offset, bytes)?;
        Ok(Self {
            map: Arc::clone(map),
            offset,
            words,
        })
    }
}

impl WordRead for RoWords {
    fn word_len(&self) -> usize {
        self.words
    }

    fn load_word(&self, index: usize) -> Option<u64> {
        if index >= self.words {
            return None;
        }
        let offset = index.checked_mul(8)?.checked_add(self.offset)?;
        self.map.load64(offset)
    }

    fn copy_out(&self, start: usize, dst: &mut [u64]) -> bool {
        // SAFETY: `new` validated through `data_range` that `offset` is
        // 8-aligned (the mapping is page-aligned) and that `words` words from
        // it lie inside the mapping, which `self.map` keeps alive. The
        // mapping is at least readable, and `load_span` only performs relaxed
        // 8-byte atomic loads, which are defined on a read-only mapping on
        // the supported targets.
        unsafe { access::load_span(self.map.data_words(self.offset), self.words, start, dst) }
    }
}

/// Write-only data area of one ring in a region this side owns.
pub struct RwWords {
    map: Arc<Mapping>,
    offset: usize,
    words: usize,
}

impl RwWords {
    fn new(map: &Arc<Mapping>, offset: u64, bytes: u64) -> Result<Self, ShmError> {
        if !map.writable {
            return Err(ShmError::Internal);
        }
        let (offset, words) = data_range(map, offset, bytes)?;
        Ok(Self {
            map: Arc::clone(map),
            offset,
            words,
        })
    }
}

impl WordWrite for RwWords {
    fn word_len(&self) -> usize {
        self.words
    }

    fn store_word(&self, index: usize, value: u64) -> bool {
        if index >= self.words {
            return false;
        }
        let Some(offset) = index
            .checked_mul(8)
            .and_then(|bytes| bytes.checked_add(self.offset))
        else {
            return false;
        };
        self.map.store64(offset, value, Ordering::Relaxed)
    }

    fn copy_in(&self, start: usize, src: &[u64]) -> bool {
        // SAFETY: `new` checked that the mapping is writable and validated
        // through `data_range` that `offset` is 8-aligned (the mapping is
        // page-aligned) and that `words` words from it lie inside the
        // mapping, which `self.map` keeps alive.
        unsafe { access::store_span(self.map.data_words(self.offset), self.words, start, src) }
    }

    fn copy_in_bytes(&self, start: usize, src: &[u8]) -> bool {
        // SAFETY: as in `copy_in`. `src` is private memory of the caller: no
        // safe code can form a byte slice over this mapping, which is only
        // reached through raw pointers and atomic operations.
        unsafe { access::store_byte_span(self.map.data_words(self.offset), self.words, start, src) }
    }

    fn zero_words(&self, start: usize, count: usize) -> bool {
        // SAFETY: as in `copy_in`.
        unsafe { access::zero_span(self.map.data_words(self.offset), self.words, start, count) }
    }
}

/// A memfd that can never be made executable, where the kernel supports
/// saying so.
fn memfd(name: &CStr, flags: libc::c_uint) -> Result<OwnedFd, ShmError> {
    with_noexec_seal(flags, |flags| {
        // SAFETY: `name` is a valid C string; the call has no other
        // preconditions.
        let fd = unsafe { libc::memfd_create(name.as_ptr(), flags) };
        if fd < 0 {
            return Err(last_errno());
        }
        // SAFETY: `fd` is a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    })
    .map_err(|errno| ShmError::Os {
        op: "memfd_create",
        errno,
    })
}

/// Calls `create` with `MFD_NOEXEC_SEAL` added, and once more without it if
/// the kernel does not know the flag (`EINVAL`). Other errors are final.
fn with_noexec_seal<T>(
    flags: libc::c_uint,
    mut create: impl FnMut(libc::c_uint) -> Result<T, i32>,
) -> Result<T, i32> {
    match create(flags | libc::MFD_NOEXEC_SEAL) {
        Err(libc::EINVAL) => create(flags),
        result => result,
    }
}

/// Allocates all blocks of the first `len` bytes, so that running out of
/// memory is an error here and not a `SIGBUS` at a later access.
fn allocate(fd: BorrowedFd<'_>, len: u64) -> Result<(), ShmError> {
    let len = libc::off_t::try_from(len).map_err(|_| ShmError::AddressSpace)?;
    retry_interrupted(|| {
        // SAFETY: plain system call on a descriptor we hold.
        if unsafe { libc::fallocate(fd.as_raw_fd(), 0, 0, len) } != 0 {
            return Err(last_errno());
        }
        Ok(())
    })
    .map_err(|errno| ShmError::Os {
        op: "fallocate",
        errno,
    })
}

/// Repeats `call` while it fails with `EINTR`, [`ALLOCATE_ATTEMPTS`] times in
/// all at most.
fn retry_interrupted(mut call: impl FnMut() -> Result<(), i32>) -> Result<(), i32> {
    for _ in 1..ALLOCATE_ATTEMPTS {
        match call() {
            Err(libc::EINTR) => {}
            result => return result,
        }
    }
    call()
}

fn set_len(fd: BorrowedFd<'_>, len: u64) -> Result<(), ShmError> {
    let len = libc::off_t::try_from(len).map_err(|_| ShmError::AddressSpace)?;
    // SAFETY: plain system call on a descriptor we hold.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), len) } != 0 {
        return Err(os_error("ftruncate"));
    }
    Ok(())
}

fn add_seals(fd: BorrowedFd<'_>, seals: libc::c_int) -> Result<(), ShmError> {
    // SAFETY: plain system call on a descriptor we hold.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(os_error("F_ADD_SEALS"));
    }
    Ok(())
}

fn get_seals(fd: BorrowedFd<'_>) -> Result<libc::c_int, ShmError> {
    // SAFETY: plain system call on a descriptor we hold.
    let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 {
        return Err(os_error("F_GET_SEALS"));
    }
    Ok(seals)
}

fn file_len(fd: BorrowedFd<'_>) -> Result<u64, ShmError> {
    // SAFETY: an all-zero `stat` is a valid value for the kernel to fill.
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `stat` is a valid, writable `stat` for the duration of the call.
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut stat) } != 0 {
        return Err(os_error("fstat"));
    }
    u64::try_from(stat.st_size).map_err(|_| ShmError::Internal)
}

/// Checks seals and size of an fd before anything is mapped.
fn check_fd(
    fd: BorrowedFd<'_>,
    required: libc::c_int,
    forbidden: libc::c_int,
    bytes: u64,
) -> Result<(), ShmError> {
    let have = get_seals(fd)?;
    if have & required != required || have & forbidden != 0 {
        return Err(ShmError::Seals {
            have,
            want: required,
        });
    }
    let len = file_len(fd)?;
    if len != bytes {
        return Err(ShmError::Size {
            have: len,
            want: bytes,
        });
    }
    Ok(())
}

/// One take-once flag per validator ring (`0..=K`), allocated fallibly. The
/// caller has already tied `feed_ring_count` to a real file: K + 1 header
/// slots of 128 bytes each lie inside V, so this is at most 1/128 of its size.
fn taken_flags(feed_ring_count: u32) -> Result<Vec<AtomicBool>, ShmError> {
    let slots = usize::try_from(feed_ring_count)
        .ok()
        .and_then(|rings| rings.checked_add(1))
        .ok_or(ShmError::AddressSpace)?;
    let mut flags = Vec::new();
    flags
        .try_reserve_exact(slots)
        .map_err(|_| ShmError::Alloc)?;
    flags.resize_with(slots, || AtomicBool::new(false));
    Ok(flags)
}

/// Refuses a ring on which not even an empty record fits.
fn usable_max_record(max_record_bytes: u32) -> Result<u32, ShmError> {
    if u64::from(max_record_bytes) < HEADER_BYTES {
        return Err(ShmError::NoRecordFits { max_record_bytes });
    }
    Ok(max_record_bytes)
}

fn claim(flag: Option<&AtomicBool>) -> Result<(), ShmError> {
    let flag = flag.ok_or(ShmError::RingId)?;
    if flag.swap(true, Ordering::AcqRel) {
        return Err(ShmError::Taken);
    }
    Ok(())
}

/// Page type backing V.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageKind {
    Huge2M,
    Regular,
}

/// What happened while V was set up; for logs, metrics and benchmark reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionReport {
    pub page_kind: PageKind,
    /// Why the huge-page attempt was abandoned, if it was.
    pub huge_error: Option<ShmError>,
    /// errno of the best-effort `mlock`, if it failed.
    pub mlock_errno: Option<i32>,
}

/// Validator-written control words of V. Store-only, plus the wake word.
pub struct ValidatorControl {
    pub generation: RwU64,
    pub validator_state: RwU32,
    /// Futex word of the feed direction.
    pub feed_wake: WakeCell,
    pub inject_parked: RwU32,
    pub rings_high_watermark: RwU32,
    pub dropped_no_ring: RwU64,
    pub dropped_events_contention: RwU64,
    /// The clock of the three words above
    /// ([`crate::layout::VControl::mirror_clock`]). Stored after them.
    pub mirror_clock_ns: RwU64,
}

/// Region V on the validator: created, pre-faulted and sealed once per
/// process and reused by every session. It is never unmapped while a handle
/// exists.
pub struct ValidatorRegion {
    fd: OwnedFd,
    map: Arc<Mapping>,
    layout: Layout,
    limits: Limits,
    report: RegionReport,
    /// The feed memory policy is set on V and on every R (design 29.1).
    numa_policy: bool,
    /// Its outcome; written on creation of V and of each R.
    numa: Mutex<NumaPolicyReport>,
    /// What became of the memory of this region's retired sessions.
    ledger: Arc<ReleaseLedger>,
    rings_taken: Vec<AtomicBool>,
    inject_tail_taken: AtomicBool,
    query_req_tail_taken: AtomicBool,
}

impl ValidatorRegion {
    /// Creates V: tries 2 MiB huge pages and falls back to regular pages if
    /// the allocation, the mapping or the seals are unavailable; maps it
    /// read-write, write-touches every page, locks it best effort, writes
    /// the magic and versions, applies all seals in one call and verifies
    /// that they took effect. Sets no memory policy, on V or on any R
    /// ([`Self::create_with_numa_policy`]).
    pub fn create(config: &LayoutConfig, limits: &Limits) -> Result<Self, ShmError> {
        Self::create_with_numa_policy(config, limits, false)
    }

    /// [`Self::create`], and with `numa_policy` the feed memory policy of
    /// design 29.1 on V and on every R this region creates: each mapping
    /// is bound to the nodes the creating thread may allocate on, after
    /// `mmap` and before any of its pages is populated. A creating thread
    /// with a memory policy of its own keeps it: nothing is bound and the
    /// outcome is [`NumaPolicy::Inherited`] (design 29.2). A refusal never
    /// fails a creation and never causes the fallback to regular pages; it
    /// is reported by [`Self::numa_policy`]. Without `numa_policy` no
    /// policy call is made at all. Only a mapping that is bound is created
    /// inaccessible and given its protection after the bind, so none of its
    /// pages is populated before the policy, whatever this process locks.
    /// Every other mapping (policy off, inherited, a refused query) is made
    /// with its protection directly, as without the policy; one whose bind or
    /// protection is refused is made so again on a fresh file (design 29.2).
    pub fn create_with_numa_policy(
        config: &LayoutConfig,
        limits: &Limits,
        numa_policy: bool,
    ) -> Result<Self, ShmError> {
        let layout = Layout::new(config)?;
        limits.validate()?;
        // The policy of an abandoned huge-page attempt is not reported.
        let (fd, map, v_policy, page_kind, huge_error) =
            match Self::build(&layout, true, numa_policy) {
                Ok((fd, map, policy)) => (fd, map, policy, PageKind::Huge2M, None),
                Err(error) => {
                    let (fd, map, policy) = Self::build(&layout, false, numa_policy)?;
                    (fd, map, policy, PageKind::Regular, Some(error))
                }
            };
        let mlock_errno = map.mlock();
        let rings_taken = taken_flags(layout.feed_ring_count())?;
        Ok(Self {
            fd,
            map,
            layout,
            limits: *limits,
            report: RegionReport {
                page_kind,
                huge_error,
                mlock_errno,
            },
            numa_policy,
            numa: Mutex::new(NumaPolicyReport {
                v: v_policy,
                first_failure: v_policy.failed().then_some((PolicyRegion::V, v_policy)),
                inherited: v_policy == NumaPolicy::Inherited,
            }),
            ledger: Arc::new(ReleaseLedger::default()),
            rings_taken,
            inject_tail_taken: AtomicBool::new(false),
            query_req_tail_taken: AtomicBool::new(false),
        })
    }

    fn build(
        layout: &Layout,
        huge: bool,
        numa_policy: bool,
    ) -> Result<(OwnedFd, Arc<Mapping>, NumaPolicy), ShmError> {
        let mut flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        if huge {
            flags |= libc::MFD_HUGETLB | libc::MFD_HUGE_2MB;
        }
        // Map first, seal afterwards: `F_SEAL_FUTURE_WRITE` keeps this
        // mapping writable and refuses every later one. A mapping that is
        // bound is read-write only after the bind (design 29.2); the first
        // page is touched only after that.
        let (fd, map, policy) =
            reserved::create(c"mev-v", flags, layout.v_bytes(), true, numa_policy, |_| {})?;
        if !map.prefault() {
            return Err(ShmError::Internal);
        }
        let magic = to_offset(V_MAGIC).ok_or(ShmError::Internal)?;
        let api = to_offset(V_API_VERSION).ok_or(ShmError::Internal)?;
        let version = to_offset(V_LAYOUT_VERSION).ok_or(ShmError::Internal)?;
        if !(map.store64(magic, MAGIC, Ordering::SeqCst)
            && map.store32(api, API_VERSION, Ordering::SeqCst)
            && map.store32(version, LAYOUT_VERSION, Ordering::SeqCst))
        {
            return Err(ShmError::Internal);
        }
        add_seals(fd.as_fd(), V_SEALS)?;
        check_fd(fd.as_fd(), V_SEALS, 0, layout.v_bytes())?;
        // Self-test: a second writable shared mapping must be refused.
        if Mapping::new(fd.as_fd(), layout.v_bytes(), true).is_ok() {
            return Err(ShmError::SealSelfTest);
        }
        Ok((fd, map, policy))
    }

    /// The feed memory policy of this region and its sessions (design
    /// 29.1): V's outcome and the first region on which it did not take
    /// effect.
    pub fn numa_policy(&self) -> NumaPolicyReport {
        *self.numa.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps `outcome` of `region` if it is the first failure.
    fn note_numa_policy(&self, region: PolicyRegion, outcome: NumaPolicy) {
        if !outcome.failed() {
            return;
        }
        let mut report = self.numa.lock().unwrap_or_else(PoisonError::into_inner);
        if report.first_failure.is_none() {
            report.first_failure = Some((region, outcome));
        }
    }

    /// Notes that an R was created under an inherited policy.
    fn note_inherited(&self) {
        self.numa
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .inherited = true;
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn report(&self) -> RegionReport {
        self.report
    }

    /// What became of the memory of this region's sessions that the
    /// validator is done with (design 23.2): how many R had their pages
    /// released, how many could not be, and the errno of the latest
    /// failure. Counted wherever the release ran: the creating thread's
    /// [`reclaim_session_mappings`], its exit, or the cleanup thread.
    pub fn release_report(&self) -> ReleaseReport {
        self.ledger.report()
    }

    /// How many R of this region the calling thread still owns: created by
    /// it and not yet retired. After [`reclaim_session_mappings`] these are
    /// the ones something else still refers to. R of other regions, and R
    /// created by other threads, are not counted.
    pub fn owned_session_mappings(&self) -> usize {
        SESSION_PINS
            .try_with(|pins| {
                pins.try_borrow().map_or(0, |pins| {
                    pins.as_ref().map_or(0, |pins| {
                        pins.mappings
                            .iter()
                            .filter(|pin| Arc::ptr_eq(&pin.ledger, &self.ledger))
                            .count()
                    })
                })
            })
            .unwrap_or(0)
    }

    /// For a teardown that stops waiting: gives up every R of this region
    /// that the calling thread owns. One that nothing else refers to is
    /// retired as [`reclaim_session_mappings`] would. One that is still
    /// referred to is leaked for the life of the process: it stays mapped,
    /// its descriptor stays open and its pages are never released, whatever
    /// is dropped afterwards, and it is not handed to the cleanup thread when
    /// this thread exits. `kept` is called once for each such R, with its
    /// generation and the number of references to its mapping besides this
    /// thread's own ([`SessionRegion::mapping_refs`] less one, as read at the
    /// moment it was decided). `kept` must not call back into this module.
    /// Returns how many were retired. R of other regions are not touched.
    pub fn abandon_session_mappings(&self, mut kept: impl FnMut(u64, usize)) -> usize {
        SESSION_PINS
            .try_with(|pins| {
                let Ok(mut pins) = pins.try_borrow_mut() else {
                    return 0;
                };
                let Some(pins) = pins.as_mut() else {
                    return 0;
                };
                let mut retired = 0usize;
                let mut index = 0usize;
                while let Some(pin) = pins.mappings.get(index) {
                    if !Arc::ptr_eq(&pin.ledger, &self.ledger) {
                        index = index.saturating_add(1);
                        continue;
                    }
                    // Read once: this decides, even if the last other
                    // reference is dropped right after.
                    let others = Arc::strong_count(&pin.mapping).saturating_sub(1);
                    let pin = pins.mappings.swap_remove(index);
                    if others == 0 {
                        pin.release();
                        retired = retired.saturating_add(1);
                    } else {
                        let generation = pin.generation;
                        // Leaked first: an unwinding `kept` must not drop it.
                        std::mem::forget(pin);
                        kept(generation, others);
                    }
                }
                retired
            })
            .unwrap_or(0)
    }

    /// Makes the next `count` releases of this region's retired sessions
    /// fail with `errno` without calling the kernel, as a kernel that
    /// refuses the hole punch would: the R is unmapped and its descriptor
    /// closed all the same, and the failure is accounted like a real one.
    /// For tests.
    #[cfg(any(test, feature = "dev-context-only-utils"))]
    pub fn fail_next_releases(&self, count: u32, errno: i32) {
        *self
            .ledger
            .fail_next
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = (count, errno);
    }

    /// Makes the next `count` creations of an R of this region fail with
    /// [`ShmError::Alloc`] before anything is prepared, as a kernel out of
    /// memory would. The failure is inside the creation itself: whatever
    /// an admission does before it creates
    /// ([`ValidatorRegion::admit_session_with`]'s `before_create`) has
    /// happened by then.
    #[cfg(any(test, feature = "dev-context-only-utils"))]
    pub fn fail_next_creates(&self, count: u32) {
        self.ledger.fail_creates.store(count, Ordering::SeqCst);
    }

    /// The admission of a new session under the limit of design 23.2, in
    /// one step on the calling thread, which must be the one that creates
    /// this region's sessions:
    ///
    /// 1. every R of the calling thread that nothing refers to any more is
    ///    retired ([`reclaim_session_mappings`]; the count is returned);
    /// 2. if at least `max_unreleased` sessions of this region then have
    ///    memory that could not be released, nothing is created
    ///    ([`SessionRefusal::Unreleased`]);
    /// 3. otherwise the R of `generation` is created as by
    ///    [`ValidatorRegion::new_session`], without another reclaim.
    ///
    /// So the count that was compared is the count after the only reclaim
    /// of this admission, and that reclaim's result is not lost.
    pub fn admit_session(&self, generation: u64, max_unreleased: u64) -> SessionAdmission {
        self.admit_session_with(generation, max_unreleased, || {})
    }

    /// [`Self::admit_session`] with `before_create` called between steps 2
    /// and 3: once, only when the limit did not refuse the admission, and
    /// before anything of R is prepared (design 23.4: the caller charges
    /// its attach interval there). It must not block.
    pub fn admit_session_with(
        &self,
        generation: u64,
        max_unreleased: u64,
        before_create: impl FnOnce(),
    ) -> SessionAdmission {
        let reclaimed = reclaim_session_mappings();
        let report = self.ledger.report();
        let outcome = if report.unreleased >= max_unreleased {
            Err(SessionRefusal::Unreleased(report))
        } else {
            before_create();
            self.create_session(generation).map_err(SessionRefusal::Shm)
        };
        SessionAdmission { reclaimed, outcome }
    }

    /// The sealed fd, to send to a runner.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Handles to the validator's control words.
    pub fn control(&self) -> Result<ValidatorControl, ShmError> {
        let map = &self.map;
        Ok(ValidatorControl {
            generation: RwU64::new(map, V_GENERATION)?,
            validator_state: RwU32::new(map, V_VALIDATOR_STATE)?,
            feed_wake: WakeCell::new_broadcast(map, V_FEED_WAKE_SEQ)?,
            inject_parked: RwU32::new(map, V_INJECT_PARKED)?,
            rings_high_watermark: RwU32::new(map, V_RINGS_HIGH_WATERMARK)?,
            dropped_no_ring: RwU64::new(map, V_DROPPED_NO_RING)?,
            dropped_events_contention: RwU64::new(map, V_DROPPED_EVENTS_CONTENTION)?,
            mirror_clock_ns: RwU64::new(map, V_MIRROR_CLOCK_NS)?,
        })
    }

    /// The producer of ring `ring_id` (`0..=K`; K is the query-response
    /// ring). Handed out once per process: its cursors and sequences continue
    /// across sessions. Its maximum record length is
    /// [`Limits::ring_max_record`] of the ring's capacity; if that is below
    /// one header the ring is refused with [`ShmError::NoRecordFits`] and
    /// stays untaken.
    pub fn take_ring_producer(&self, ring_id: u32) -> Result<RingProducer, ShmError> {
        let (data, bytes) = self.layout.ring_data(ring_id).ok_or(ShmError::RingId)?;
        let header = self
            .layout
            .ring_header_offset(ring_id)
            .ok_or(ShmError::RingId)?;
        let index = usize::try_from(ring_id).map_err(|_| ShmError::RingId)?;
        let max_record = usable_max_record(self.limits.ring_max_record(bytes))?;
        claim(self.rings_taken.get(index))?;
        let map = &self.map;
        let cell = |field: u64| {
            header
                .checked_add(field)
                .ok_or(ShmError::Internal)
                .and_then(|offset| RwU64::new(map, offset))
        };
        let producer = Producer::new(
            RwWords::new(map, data, bytes)?,
            ProducerCells {
                head: cell(HDR_HEAD)?,
                next_seq: cell(HDR_NEXT_SEQ)?,
                dropped: cell(HDR_DROPPED)?,
            },
            bytes,
            max_record,
        )?;
        Ok(RingProducer {
            ring_id,
            v: Arc::clone(map),
            producer,
            epoch: EpochCells {
                start_head: cell(HDR_EPOCH_START_HEAD)?,
                start_seq: cell(HDR_EPOCH_START_SEQ)?,
                generation: cell(HDR_EPOCH_GEN)?,
            },
        })
    }

    fn tagged_writer(&self, base: u64) -> Result<TaggedTailWriter<RwU64>, ShmError> {
        let tail = base.checked_add(TAGGED_TAIL).ok_or(ShmError::Internal)?;
        let generation = base
            .checked_add(TAGGED_GENERATION)
            .ok_or(ShmError::Internal)?;
        Ok(TaggedTailWriter::new(
            RwU64::new(&self.map, tail)?,
            RwU64::new(&self.map, generation)?,
        ))
    }

    /// Writer of the validator's generation-tagged inject-ring tail. Handed
    /// out once per process.
    pub fn take_inject_tail(&self) -> Result<TaggedTailWriter<RwU64>, ShmError> {
        claim(Some(&self.inject_tail_taken))?;
        self.tagged_writer(V_INJECT_TAIL)
    }

    /// Writer of the validator's generation-tagged query-request-ring tail.
    /// Handed out once per process.
    pub fn take_query_req_tail(&self) -> Result<TaggedTailWriter<RwU64>, ShmError> {
        claim(Some(&self.query_req_tail_taken))?;
        self.tagged_writer(V_QUERY_REQ_TAIL)
    }

    /// Creates the region R of a new session: a fresh memfd with all its
    /// blocks allocated, mapped read-only here with every page read once and
    /// locked best effort, then sealed in one call and verified. Its rings
    /// and cursors start at zero. The runner can still punch holes in it.
    ///
    /// The calling thread owns the mapping and is the one to retire it, see
    /// [`reclaim_session_mappings`], which this calls first. Once the
    /// returned region and every handle taken from it are gone, that
    /// retirement unmaps R, releases every page of the file (so a peer that
    /// keeps the descriptor or a mapping no longer keeps this process's
    /// memory; design 23.2) and closes the descriptor.
    pub fn new_session(&self, generation: u64) -> Result<SessionRegion, ShmError> {
        if generation == 0 {
            return Err(ShmError::Generation);
        }
        reclaim_session_mappings();
        self.create_session(generation)
    }

    /// Creates the region R of `generation`; reclaims nothing.
    fn create_session(&self, generation: u64) -> Result<SessionRegion, ShmError> {
        if generation == 0 {
            return Err(ShmError::Generation);
        }
        #[cfg(any(test, feature = "dev-context-only-utils"))]
        if self
            .ledger
            .fail_creates
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return Err(ShmError::Alloc);
        }
        let bytes = self.layout.r_bytes();
        // Mapped before its blocks are allocated, so that the feed memory
        // policy (design 29.1), shared by every mapping of the file, is in
        // place when `allocate` places the pages. A mapping that is bound is
        // read-only only after the bind, so nothing is populated before it
        // (design 29.2). The outcome is noted as soon as it is final, so a
        // refusal is kept even if this creation fails afterwards. Nothing
        // touches the mapping before `allocate` has succeeded.
        let (fd, map, numa_policy) = reserved::create(
            c"mev-r",
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            bytes,
            false,
            self.numa_policy,
            |outcome| self.note_numa_policy(PolicyRegion::R { generation }, outcome),
        )?;
        let fd = Arc::new(fd);
        allocate(fd.as_fd(), bytes)?;
        if !map.read_touch() {
            return Err(ShmError::Internal);
        }
        let mlock_errno = map.mlock();
        add_seals(fd.as_fd(), BASE_SEALS)?;
        check_fd(fd.as_fd(), BASE_SEALS, WRITE_SEALS, bytes)?;
        pin_session_mapping(SessionPin {
            generation,
            mapping: Arc::clone(&map),
            fd: Arc::clone(&fd),
            bytes,
            ledger: Arc::clone(&self.ledger),
        })?;
        if numa_policy == NumaPolicy::Inherited {
            self.note_inherited();
        }
        Ok(SessionRegion {
            fd,
            map,
            mlock_errno,
            #[cfg(test)]
            numa_policy,
            v: Arc::clone(&self.map),
            layout: self.layout,
            generation,
            inject_taken: AtomicBool::new(false),
            query_req_taken: AtomicBool::new(false),
        })
    }
}

/// Why a publish on a validator ring was refused before reaching the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishError {
    /// The tail belongs to a session of another [`ValidatorRegion`]. Nothing
    /// was changed: the ring was not cut over.
    WrongRegion,
    /// The tail belongs to another ring.
    WrongRing,
    /// The tail belongs to a session older than the one this ring serves.
    StaleSession,
    Ring(ProducerError),
}

/// The tail slot of one validator ring in one session's R, as the validator
/// reads it. It remembers which V its session was created for, so it can
/// only drive rings of that V.
pub struct SessionRingTail {
    ring_id: u32,
    generation: u64,
    v: Arc<Mapping>,
    tail: PlainTail<RoU64>,
}

impl SessionRingTail {
    pub fn ring_id(&self) -> u32 {
        self.ring_id
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The peer's raw, unvalidated tail value. For diagnostics and tests; the
    /// producer validates it itself.
    pub fn load(&self) -> u64 {
        self.tail.load_tail().unwrap_or(0)
    }
}

/// Producer of one validator ring. It serves one session at a time and cuts
/// the ring over to a newer session before the first publish for it.
pub struct RingProducer {
    ring_id: u32,
    v: Arc<Mapping>,
    producer: Producer<RwWords, RwU64>,
    epoch: EpochCells<RwU64>,
}

impl RingProducer {
    pub fn ring_id(&self) -> u32 {
        self.ring_id
    }

    /// Private cursors and counters.
    pub fn state(&self) -> &Producer<RwWords, RwU64> {
        &self.producer
    }

    fn enter(&mut self, tail: &SessionRingTail) -> Result<(), PublishError> {
        // Checked before anything else: a session of another region must not
        // move this ring into an unrelated epoch.
        if !Arc::ptr_eq(&tail.v, &self.v) {
            return Err(PublishError::WrongRegion);
        }
        if tail.ring_id != self.ring_id {
            return Err(PublishError::WrongRing);
        }
        let current = self.producer.generation();
        if tail.generation < current {
            return Err(PublishError::StaleSession);
        }
        if tail.generation > current {
            self.producer
                .cutover(&self.epoch, tail.generation)
                .map_err(PublishError::Ring)?;
        }
        Ok(())
    }

    /// [`Producer::has_room`] for the session `tail` belongs to.
    pub fn has_room(&mut self, tail: &SessionRingTail, max_len: u32) -> Result<bool, PublishError> {
        self.enter(tail)?;
        Ok(self.producer.has_room(&tail.tail, max_len))
    }

    /// [`Producer::offer`] for the session `tail` belongs to. With no
    /// sequence left it is [`ProducerError::SequenceExhausted`] whether the
    /// ring has room or not, so an accepted offer can always be committed
    /// or counted lost.
    pub fn offer(
        &mut self,
        tail: &SessionRingTail,
        max_len: u32,
    ) -> Result<Reservation<'_, RwWords, RwU64>, PublishError> {
        self.enter(tail)?;
        if self.producer.next_seq() == u64::MAX {
            return Err(PublishError::Ring(ProducerError::SequenceExhausted));
        }
        self.producer
            .offer(&tail.tail, max_len)
            .map_err(PublishError::Ring)
    }

    /// Counts the record of an accepted [`Self::offer`] that was not
    /// committed as lost, as a full ring counts a drop: `dropped` and
    /// `next_seq` advance and are mirrored, the head does not move, and the
    /// consumer reports a sequence gap. Call it once, after that offer's
    /// reservation is gone and before anything else on this ring.
    pub fn count_lost(&mut self) -> Result<(), ProducerError> {
        self.producer.count_lost()
    }

    /// [`Producer::publish`] for the session `tail` belongs to.
    pub fn publish(
        &mut self,
        tail: &SessionRingTail,
        kind: u16,
        flags: u16,
        payload: &[u8],
    ) -> Result<u64, PublishError> {
        self.enter(tail)?;
        self.producer
            .publish(&tail.tail, kind, flags, payload)
            .map_err(PublishError::Ring)
    }
}

/// What the runner's `runner_ready` word says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Readiness {
    /// 0: the runner has not finished attaching.
    Pending,
    /// 1: the runner consumes its rings.
    Ready,
}

/// Runner-written control words of R, as the validator reads them.
pub struct SessionControl {
    runner_ready: RoU32,
    pub feed_parked: RoU32,
    /// Futex word of the inject direction.
    pub inject_wake: WaitCell,
    pub heartbeat: RoU64,
}

impl SessionControl {
    /// Reads `runner_ready`. The word is the peer's: any value other than 0
    /// or 1 is reported as [`ShmError::PeerValue`] and never as readiness.
    pub fn readiness(&self) -> Result<Readiness, ShmError> {
        match self.runner_ready.load_seq_cst() {
            RUNNER_READY_PENDING => Ok(Readiness::Pending),
            RUNNER_READY_READY => Ok(Readiness::Ready),
            other => Err(ShmError::PeerValue {
                field: "runner_ready",
                value: u64::from(other),
            }),
        }
    }
}

/// Consumer of the inject ring on the validator.
pub type InjectConsumer = Consumer<RoWords, RoU64, InjectLimits>;
/// Consumer of the query-request ring on the validator.
pub type QueryRequestConsumer = Consumer<RoWords, RoU64, QueryRequestLimits>;

/// Holds on to the mapping of one region R ([`SessionRegion::retention`]).
/// While it exists R is neither unmapped nor released, on any thread.
/// Dropping it gives R back to the ordinary retirement.
pub struct SessionRetention {
    map: Arc<Mapping>,
}

impl SessionRetention {
    /// [`SessionRegion::mapping_refs`], this reference included.
    pub fn refs(&self) -> usize {
        Arc::strong_count(&self.map)
    }

    /// R stays mapped, its descriptor open and its pages allocated, until
    /// the process exits.
    pub fn retain_forever(self) {
        std::mem::forget(self);
    }
}

/// Region R of one session on the validator: mapped read-only. Once it and
/// every handle taken from it are dropped, the thread that created it can
/// retire R with [`reclaim_session_mappings`] (unmap, release the pages,
/// close the descriptor); dropping does none of that.
pub struct SessionRegion {
    /// Shared with the creating thread's pin, which closes it last.
    fd: Arc<OwnedFd>,
    map: Arc<Mapping>,
    mlock_errno: Option<i32>,
    /// The feed memory policy on this R, for this module's tests; the
    /// region's [`ValidatorRegion::numa_policy`] is what is reported.
    #[cfg(test)]
    numa_policy: NumaPolicy,
    /// The V this session was created for.
    v: Arc<Mapping>,
    layout: Layout,
    generation: u64,
    inject_taken: AtomicBool,
    query_req_taken: AtomicBool,
}

impl SessionRegion {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The sealed fd, to send to the runner.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// errno of the best-effort `mlock` of R, if it failed.
    pub fn mlock_errno(&self) -> Option<i32> {
        self.mlock_errno
    }

    /// References to the mapping of R now: the creating thread's, this
    /// region's own, one for each handle taken from it and one for each
    /// [`SessionRetention`].
    pub fn mapping_refs(&self) -> usize {
        Arc::strong_count(&self.map)
    }

    /// A reference to R that keeps it from being retired while it exists.
    pub fn retention(&self) -> SessionRetention {
        SessionRetention {
            map: Arc::clone(&self.map),
        }
    }

    pub fn control(&self) -> Result<SessionControl, ShmError> {
        let map = &self.map;
        Ok(SessionControl {
            runner_ready: RoU32::new(map, R_RUNNER_READY)?,
            feed_parked: RoU32::new(map, R_FEED_PARKED)?,
            inject_wake: WaitCell::new(map, R_INJECT_WAKE_SEQ)?,
            heartbeat: RoU64::new(map, R_HEARTBEAT)?,
        })
    }

    /// The runner's tail of validator ring `ring_id` (`0..=K`).
    pub fn ring_tail(&self, ring_id: u32) -> Result<SessionRingTail, ShmError> {
        let slot = self
            .layout
            .ring_tail_offset(ring_id)
            .ok_or(ShmError::RingId)?;
        let offset = slot.checked_add(SLOT_TAIL).ok_or(ShmError::Internal)?;
        Ok(SessionRingTail {
            ring_id,
            generation: self.generation,
            v: Arc::clone(&self.v),
            tail: PlainTail(RoU64::new(&self.map, offset)?),
        })
    }

    fn inbound<K: KindLimits>(
        &self,
        header: u64,
        data: (u64, u64),
        limits: K,
    ) -> Result<Consumer<RoWords, RoU64, K>, ShmError> {
        let map = &self.map;
        let head = header.checked_add(HDR_HEAD).ok_or(ShmError::Internal)?;
        let next_seq = header.checked_add(HDR_NEXT_SEQ).ok_or(ShmError::Internal)?;
        Ok(Consumer::new(
            RoWords::new(map, data.0, data.1)?,
            ConsumerCells {
                head: RoU64::new(map, head)?,
                next_seq: RoU64::new(map, next_seq)?,
            },
            limits,
            Mode::Inbound,
            data.1,
        )?)
    }

    /// The consumer of this session's inject ring, positioned at zero with
    /// the inject kinds and limits. Handed out once per session.
    pub fn take_inject_consumer(&self) -> Result<InjectConsumer, ShmError> {
        let data = self.layout.inject_data();
        let limits = InjectLimits::for_capacity(data.1);
        usable_max_record(limits.max_any())?;
        claim(Some(&self.inject_taken))?;
        self.inbound(self.layout.inject_header_offset(), data, limits)
    }

    /// The consumer of this session's query-request ring, positioned at zero
    /// with the query kinds and limits. Handed out once per session.
    pub fn take_query_req_consumer(&self) -> Result<QueryRequestConsumer, ShmError> {
        let data = self.layout.query_req_data();
        let limits = QueryRequestLimits::for_capacity(data.1);
        usable_max_record(limits.max_any())?;
        claim(Some(&self.query_req_taken))?;
        self.inbound(self.layout.query_req_header_offset(), data, limits)
    }
}

/// Control words on the runner: its own in R (store-only, plus the wake
/// word) and the validator's in V (load-only).
pub struct RunnerControl {
    pub runner_ready: RwU32,
    pub feed_parked: RwU32,
    /// Futex word of the inject direction.
    pub inject_wake: WakeCell,
    pub heartbeat: RwU64,
    pub generation: RoU64,
    pub validator_state: RoU32,
    /// Futex word of the feed direction.
    pub feed_wake: WaitCell,
    pub inject_parked: RoU32,
    pub rings_high_watermark: RoU32,
    pub dropped_no_ring: RoU64,
    pub dropped_events_contention: RoU64,
    /// The clock of the three words above
    /// ([`crate::layout::VControl::mirror_clock`]). Loaded before them.
    pub mirror_clock_ns: RoU64,
}

impl RunnerControl {
    /// Announces that this runner consumes its rings (`runner_ready` = 1).
    pub fn announce_ready(&self) {
        self.runner_ready.store_seq_cst(RUNNER_READY_READY);
    }
}

/// One validator ring on the runner: the consumer for this session's
/// generation and the tail slot it mirrors into.
pub struct RunnerRing {
    ring_id: u32,
    consumer: FeedConsumer<RoWords, RoU64, UniformLimit>,
    dropped: RoU64,
    tail: RwU64,
}

impl RunnerRing {
    pub fn ring_id(&self) -> u32 {
        self.ring_id
    }

    /// The validator's count of records it dropped on this ring, because
    /// the ring was full or after their offer was accepted, over the life
    /// of the validator process. Informational
    /// only: loss is detected and reported from sequence numbers by
    /// [`RunnerRing::poll`], never from this counter.
    pub fn dropped(&self) -> u64 {
        self.dropped.load_relaxed()
    }

    /// Takes the next event. A record is a private copy.
    pub fn poll(&mut self) -> Result<FeedPoll<'_>, Fault> {
        self.consumer.poll()
    }

    /// Whether nothing is pending (park predicate).
    pub fn is_idle(&self) -> bool {
        self.consumer.is_idle()
    }

    /// Mirrors the private tail for the producer. Call once per batch.
    pub fn mirror_tail(&self) {
        if let Some(tail) = self.consumer.tail() {
            self.tail.store_seq_cst(tail);
        }
    }
}

/// Producer of the inject ring or the query-request ring on the runner,
/// bound to the validator's generation-tagged tail.
pub struct InboundProducer {
    producer: Producer<RwWords, RwU64>,
    tail: TaggedTailReader<RoU64>,
    generation: u64,
}

impl InboundProducer {
    /// Private cursors and counters.
    pub fn state(&self) -> &Producer<RwWords, RwU64> {
        &self.producer
    }

    /// The validator's tail for this session, if it has published one.
    pub fn consumer_tail(&self) -> Option<u64> {
        self.tail.read(self.generation)
    }

    pub fn has_room(&mut self, max_len: u32) -> bool {
        let tail = self.tail.for_generation(self.generation);
        self.producer.has_room(&tail, max_len)
    }

    pub fn offer(
        &mut self,
        max_len: u32,
    ) -> Result<Reservation<'_, RwWords, RwU64>, ProducerError> {
        let tail = self.tail.for_generation(self.generation);
        self.producer.offer(&tail, max_len)
    }

    pub fn publish(&mut self, kind: u16, flags: u16, payload: &[u8]) -> Result<u64, ProducerError> {
        let tail = self.tail.for_generation(self.generation);
        self.producer.publish(&tail, kind, flags, payload)
    }
}

/// Both regions on the runner: V read-only, R read-write.
pub struct RunnerRegions {
    v: Arc<Mapping>,
    r: Arc<Mapping>,
    layout: Layout,
    limits: Limits,
    generation: u64,
    rings_taken: Vec<AtomicBool>,
    inject_taken: AtomicBool,
    query_req_taken: AtomicBool,
    _v_fd: OwnedFd,
    _r_fd: OwnedFd,
}

impl RunnerRegions {
    /// Validates what the validator sent and maps both regions.
    ///
    /// Order: the Welcome layout and limits are validated against private
    /// bounds and recomputed; then the seals and sizes of both fds are
    /// checked; only then is anything mapped, V read-only and R read-write;
    /// finally the magic and versions at the start of V are checked.
    pub fn attach(
        v_fd: OwnedFd,
        r_fd: OwnedFd,
        welcome: &WelcomeLayout,
        limits: &Limits,
        generation: u64,
    ) -> Result<Self, ShmError> {
        if generation == 0 {
            return Err(ShmError::Generation);
        }
        let layout = Layout::from_welcome(welcome)?;
        limits.validate()?;
        check_fd(v_fd.as_fd(), V_SEALS, 0, layout.v_bytes())?;
        check_fd(r_fd.as_fd(), BASE_SEALS, WRITE_SEALS, layout.r_bytes())?;
        // Both files exist at exactly the sizes the layout requires; only now
        // is anything sized from the layout.
        let rings_taken = taken_flags(layout.feed_ring_count())?;
        let v = Mapping::new(v_fd.as_fd(), layout.v_bytes(), false)?;
        let r = Mapping::new(r_fd.as_fd(), layout.r_bytes(), true)?;

        let word = |offset: u64| to_offset(offset).and_then(|offset| v.load32(offset));
        let magic = to_offset(V_MAGIC).and_then(|offset| v.load64(offset));
        if magic != Some(MAGIC)
            || word(V_API_VERSION) != Some(API_VERSION)
            || word(V_LAYOUT_VERSION) != Some(LAYOUT_VERSION)
        {
            return Err(ShmError::Control);
        }
        Ok(Self {
            v,
            r,
            layout,
            limits: *limits,
            generation,
            rings_taken,
            inject_taken: AtomicBool::new(false),
            query_req_taken: AtomicBool::new(false),
            _v_fd: v_fd,
            _r_fd: r_fd,
        })
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn control(&self) -> Result<RunnerControl, ShmError> {
        let (v, r) = (&self.v, &self.r);
        Ok(RunnerControl {
            runner_ready: RwU32::new(r, R_RUNNER_READY)?,
            feed_parked: RwU32::new(r, R_FEED_PARKED)?,
            inject_wake: WakeCell::new(r, R_INJECT_WAKE_SEQ)?,
            heartbeat: RwU64::new(r, R_HEARTBEAT)?,
            generation: RoU64::new(v, V_GENERATION)?,
            validator_state: RoU32::new(v, V_VALIDATOR_STATE)?,
            feed_wake: WaitCell::new(v, V_FEED_WAKE_SEQ)?,
            inject_parked: RoU32::new(v, V_INJECT_PARKED)?,
            rings_high_watermark: RoU32::new(v, V_RINGS_HIGH_WATERMARK)?,
            dropped_no_ring: RoU64::new(v, V_DROPPED_NO_RING)?,
            dropped_events_contention: RoU64::new(v, V_DROPPED_EVENTS_CONTENTION)?,
            mirror_clock_ns: RoU64::new(v, V_MIRROR_CLOCK_NS)?,
        })
    }

    /// The consumer of validator ring `ring_id` (`0..=K`; K is the
    /// query-response ring) for this session. Handed out once per attach.
    pub fn take_ring(&self, ring_id: u32) -> Result<RunnerRing, ShmError> {
        let (data, bytes) = self.layout.ring_data(ring_id).ok_or(ShmError::RingId)?;
        let header = self
            .layout
            .ring_header_offset(ring_id)
            .ok_or(ShmError::RingId)?;
        let slot = self
            .layout
            .ring_tail_offset(ring_id)
            .ok_or(ShmError::RingId)?;
        let index = usize::try_from(ring_id).map_err(|_| ShmError::RingId)?;
        let max_record = usable_max_record(self.limits.ring_max_record(bytes))?;
        claim(self.rings_taken.get(index))?;
        let v = &self.v;
        let cell = |field: u64| {
            header
                .checked_add(field)
                .ok_or(ShmError::Internal)
                .and_then(|offset| RoU64::new(v, offset))
        };
        let ring = Consumer::new(
            RoWords::new(v, data, bytes)?,
            ConsumerCells {
                head: cell(HDR_HEAD)?,
                next_seq: cell(HDR_NEXT_SEQ)?,
            },
            UniformLimit(max_record),
            Mode::Feed,
            bytes,
        )?;
        let epoch = EpochView {
            start_head: cell(HDR_EPOCH_START_HEAD)?,
            start_seq: cell(HDR_EPOCH_START_SEQ)?,
            generation: cell(HDR_EPOCH_GEN)?,
        };
        let consumer =
            FeedConsumer::new(ring, epoch, self.generation).ok_or(ShmError::Generation)?;
        let tail = slot.checked_add(SLOT_TAIL).ok_or(ShmError::Internal)?;
        Ok(RunnerRing {
            ring_id,
            consumer,
            dropped: cell(HDR_DROPPED)?,
            tail: RwU64::new(&self.r, tail)?,
        })
    }

    fn inbound(
        &self,
        header: u64,
        data: (u64, u64),
        max_record: u32,
        tagged: u64,
    ) -> Result<InboundProducer, ShmError> {
        let r = &self.r;
        let cell = |field: u64| {
            header
                .checked_add(field)
                .ok_or(ShmError::Internal)
                .and_then(|offset| RwU64::new(r, offset))
        };
        let producer = Producer::new(
            RwWords::new(r, data.0, data.1)?,
            ProducerCells {
                head: cell(HDR_HEAD)?,
                next_seq: cell(HDR_NEXT_SEQ)?,
                dropped: cell(HDR_DROPPED)?,
            },
            data.1,
            max_record,
        )?;
        let tail = tagged.checked_add(TAGGED_TAIL).ok_or(ShmError::Internal)?;
        let generation = tagged
            .checked_add(TAGGED_GENERATION)
            .ok_or(ShmError::Internal)?;
        Ok(InboundProducer {
            producer,
            tail: TaggedTailReader {
                tail: RoU64::new(&self.v, tail)?,
                generation: RoU64::new(&self.v, generation)?,
            },
            generation: self.generation,
        })
    }

    /// The producer of this session's inject ring. Handed out once.
    pub fn take_inject_producer(&self) -> Result<InboundProducer, ShmError> {
        let data = self.layout.inject_data();
        let max_record = usable_max_record(effective_max_record(INJECT_MAX_RECORD_BYTES, data.1))?;
        claim(Some(&self.inject_taken))?;
        self.inbound(
            self.layout.inject_header_offset(),
            data,
            max_record,
            V_INJECT_TAIL,
        )
    }

    /// The producer of this session's query-request ring. Handed out once.
    pub fn take_query_req_producer(&self) -> Result<InboundProducer, ShmError> {
        let data = self.layout.query_req_data();
        let max_record =
            usable_max_record(effective_max_record(QUERY_REQ_MAX_RECORD_BYTES, data.1))?;
        claim(Some(&self.query_req_taken))?;
        self.inbound(
            self.layout.query_req_header_offset(),
            data,
            max_record,
            V_QUERY_REQ_TAIL,
        )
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
        crate::{
            epoch::generation_is_current,
            layout::{KIND_GET_BANKS, KIND_INJECT_REQUEST},
            ring::{LossCause, Poll, RecordHeader},
        },
        std::{
            os::unix::fs::{FileExt, MetadataExt},
            sync::mpsc::{self, TryRecvError},
        },
    };

    fn small_config() -> LayoutConfig {
        LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 65_536,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 65_536,
        }
    }

    fn small_limits() -> Limits {
        Limits {
            max_record_bytes: 4096,
            ..Limits::default()
        }
    }

    fn region() -> ValidatorRegion {
        let region = ValidatorRegion::create(&small_config(), &small_limits()).unwrap();
        let report = region.report();
        if report.page_kind == PageKind::Regular {
            eprintln!(
                "UNSUPPORTED on this host: hugetlb V ({:?}); using regular pages",
                report.huge_error
            );
        }
        if let Some(errno) = report.mlock_errno {
            eprintln!("UNSUPPORTED on this host: mlock of V (errno {errno})");
        }
        region
    }

    fn attach(region: &ValidatorRegion, session: &SessionRegion) -> RunnerRegions {
        RunnerRegions::attach(
            region.fd().try_clone_to_owned().unwrap(),
            session.fd().try_clone_to_owned().unwrap(),
            &region.layout().welcome(),
            region.limits(),
            session.generation(),
        )
        .unwrap()
    }

    fn errno_of(result: libc::c_int) -> Option<i32> {
        (result != 0).then(|| std::io::Error::last_os_error().raw_os_error().unwrap())
    }

    fn records(ring: &mut RunnerRing) -> Vec<(u64, u16, Vec<u8>)> {
        let mut out = Vec::new();
        loop {
            match ring.poll().unwrap() {
                FeedPoll::Record(view) => out.push((
                    view.header().seq,
                    view.header().kind,
                    view.payload().to_vec(),
                )),
                FeedPoll::Empty | FeedPoll::Inactive | FeedPoll::Stale => break,
                FeedPoll::Loss(loss) => panic!("unexpected {loss:?}"),
            }
        }
        ring.mirror_tail();
        out
    }

    #[test]
    fn seals_are_installed_and_enforced() {
        let region = region();
        let session = region.new_session(1).unwrap();
        let v = region.fd();
        let r = session.fd();
        let v_bytes = region.layout().v_bytes();
        let r_bytes = region.layout().r_bytes();

        let v_seals = get_seals(v).unwrap();
        assert_eq!(v_seals & V_SEALS, V_SEALS);
        let r_seals = get_seals(r).unwrap();
        assert_eq!(r_seals & (BASE_SEALS | WRITE_SEALS), BASE_SEALS);
        assert_eq!(file_len(v).unwrap(), v_bytes);
        assert_eq!(file_len(r).unwrap(), r_bytes);

        // Neither file can shrink or grow, from this or any other process.
        for (fd, bytes) in [(v, v_bytes), (r, r_bytes)] {
            let raw = fd.as_raw_fd();
            // SAFETY: plain system calls on descriptors the test holds.
            let shrink = unsafe { libc::ftruncate(raw, 0) };
            assert_eq!(errno_of(shrink), Some(libc::EPERM));
            // SAFETY: as above.
            let grow = unsafe { libc::ftruncate(raw, (bytes * 2) as libc::off_t) };
            assert_eq!(errno_of(grow), Some(libc::EPERM));
            assert_eq!(file_len(fd).unwrap(), bytes);
            // `F_SEAL_SEAL`: no seal can be added afterwards.
            assert!(matches!(
                add_seals(fd, libc::F_SEAL_WRITE),
                Err(ShmError::Os {
                    errno: libc::EPERM,
                    ..
                })
            ));
        }

        // V: no new writable shared mapping, no write, no hole punching.
        assert!(matches!(
            Mapping::new(v, v_bytes, true),
            Err(ShmError::Os {
                op: "mmap",
                errno: libc::EPERM
            })
        ));
        let byte = [1u8];
        // SAFETY: `byte` is valid for one byte; the call must fail.
        let written = unsafe { libc::pwrite(v.as_raw_fd(), byte.as_ptr().cast(), 1, 0) };
        assert_eq!(written, -1);
        // SAFETY: plain system call; the call must fail.
        let punched = unsafe {
            libc::fallocate(
                v.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                0,
                (2 << 20) as libc::off_t,
            )
        };
        assert_eq!(errno_of(punched), Some(libc::EPERM));
        // A read-only mapping of V cannot be upgraded.
        let read_only = Mapping::new(v, v_bytes, false).unwrap();
        // SAFETY: the range is the mapping just created; the call must fail.
        let upgraded = unsafe {
            libc::mprotect(
                read_only.base.as_ptr().cast(),
                read_only.len,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        assert_eq!(errno_of(upgraded), Some(libc::EACCES));
        assert_eq!(read_only.load64(0), Some(MAGIC));

        // R stays writable for the runner; a read-only handle cannot store.
        let writable = Mapping::new(r, r_bytes, true).unwrap();
        assert!(writable.store64(16, 7, Ordering::SeqCst));
        assert_eq!(session.map.load64(16), Some(7));
        assert!(!session.map.store64(16, 9, Ordering::SeqCst));
        assert!(!session.map.bump32(8));
        assert!(RwU64::new(&session.map, 16).is_err());
        assert!(RwWords::new(&session.map, 2 << 20, 4096).is_err());
        assert!(WakeCell::new(&session.map, 8).is_err());
    }

    #[test]
    fn mapping_access_is_bounds_and_alignment_checked() {
        let region = region();
        let map = &region.map;
        let len = map.len;
        assert_eq!(map.load64(len), None);
        assert_eq!(map.load64(len - 4), None);
        assert_eq!(map.load64(usize::MAX - 7), None);
        assert_eq!(map.load64(4), None);
        assert_eq!(map.load32(2), None);
        assert_eq!(map.load32(len), None);
        assert!(!map.store64(len, 1, Ordering::Relaxed));
        assert!(!map.store64(12, 1, Ordering::Relaxed));
        assert!(map.load64(len - 8).is_some());
        assert!(RoU64::new(map, u64::MAX).is_err());
        assert!(RoU32::new(map, len as u64).is_err());

        let (data, bytes) = region.layout().ring_data(0).unwrap();
        let words = RoWords::new(map, data, bytes).unwrap();
        assert_eq!(words.word_len() as u64, bytes / 8);
        assert!(words.load_word(words.word_len() - 1).is_some());
        // The handle cannot reach past its own ring, although the mapping
        // continues.
        assert_eq!(words.load_word(words.word_len()), None);
        assert_eq!(words.load_word(usize::MAX), None);
        let mut buffer = [0u64; 4];
        assert!(copy_out(&words, words.word_len() - 4, &mut buffer));
        assert!(!copy_out(&words, words.word_len() - 3, &mut buffer));
        assert!(!copy_out(&words, usize::MAX, &mut buffer));
        assert!(RoWords::new(map, data, region.layout().v_bytes()).is_err());
        assert!(RoWords::new(map, data + 4, 4096).is_err());
    }

    #[test]
    fn mapped_spans_are_checked_once_and_reach_only_their_ring() {
        let region = region();
        let session = region.new_session(1).unwrap();
        let runner = attach(&region, &session);
        let (data, bytes) = region.layout().inject_data();
        // The runner writes R through its writable mapping; the session
        // reads the same words through its read-only mapping.
        let writer = RwWords::new(&runner.r, data, bytes).unwrap();
        let reader = RoWords::new(&session.map, data, bytes).unwrap();
        let words = writer.word_len();
        assert_eq!(reader.word_len(), words);
        assert!(words >= 8);
        let last = words - 1;

        // Empty spans: valid anywhere up to and including the end.
        assert!(writer.copy_in(0, &[]));
        assert!(writer.copy_in(words, &[]));
        assert!(!writer.copy_in(words + 1, &[]));
        assert!(!writer.copy_in(usize::MAX, &[]));
        assert!(reader.copy_out(words, &mut []));
        assert!(!reader.copy_out(words + 1, &mut []));
        assert!(!reader.copy_out(usize::MAX, &mut []));

        // Exact subranges: the first, a middle and the last words.
        assert!(writer.copy_in(0, &[1, 2]));
        assert!(writer.copy_in(3, &[3, 4]));
        assert!(writer.copy_in(last - 1, &[5, 6]));
        let mut out = [0u64; 2];
        assert!(reader.copy_out(0, &mut out));
        assert_eq!(out, [1, 2]);
        assert!(reader.copy_out(3, &mut out));
        assert_eq!(out, [3, 4]);
        assert!(reader.copy_out(last - 1, &mut out));
        assert_eq!(out, [5, 6]);
        for (index, expected) in [(0, 1), (1, 2), (2, 0), (3, 3), (4, 4), (last, 6)] {
            assert_eq!(reader.load_word(index), Some(expected));
        }

        // Out of range, including `start + len` overflowing: rejected before
        // any access, so neither side changes.
        assert!(!writer.copy_in(last, &[7, 8]));
        assert!(!writer.copy_in(words, &[7]));
        assert!(!writer.copy_in(usize::MAX, &[7]));
        assert!(!writer.copy_in(usize::MAX - 1, &[7, 8, 9]));
        assert_eq!(reader.load_word(last - 1), Some(5));
        assert_eq!(reader.load_word(last), Some(6));
        let mut out = [0xAAu64; 2];
        assert!(!reader.copy_out(last, &mut out));
        assert!(!reader.copy_out(words, &mut out));
        assert!(!reader.copy_out(usize::MAX, &mut out));
        assert!(!reader.copy_out(usize::MAX - 1, &mut [0u64; 3]));
        assert_eq!(out, [0xAA; 2]);

        // A span covering the whole area; nothing past it is reachable,
        // although the mapping continues.
        let whole: Vec<u64> = (0..words as u64).map(|word| word ^ 0x5A5A).collect();
        assert!(writer.copy_in(0, &whole));
        let mut back = vec![0u64; words];
        assert!(reader.copy_out(0, &mut back));
        assert_eq!(back, whole);
        let mut over = vec![0u64; words + 1];
        assert!(!reader.copy_out(0, &mut over));
        assert!(!writer.copy_in(0, &over));
        assert_eq!(reader.load_word(0), Some(0x5A5A));
    }

    #[test]
    fn feed_rings_reach_the_runner_through_separate_mappings() {
        let region = region();
        let session = region.new_session(1).unwrap();
        let runner = attach(&region, &session);
        assert_ne!(region.map.base, runner.v.base);
        assert_ne!(session.map.base, runner.r.base);

        let rings = region.layout().feed_ring_count();
        for ring_id in [0, 3, rings] {
            let mut producer = region.take_ring_producer(ring_id).unwrap();
            let tail = session.ring_tail(ring_id).unwrap();
            let mut ring = runner.take_ring(ring_id).unwrap();
            assert!(ring.is_idle());
            assert!(matches!(ring.poll().unwrap(), FeedPoll::Inactive));

            let body: Vec<u8> = (0..100u8).map(|i| i ^ ring_id as u8).collect();
            assert_eq!(producer.publish(&tail, 7, 0, &body), Ok(0));
            assert_eq!(producer.state().generation(), 1);
            assert!(!ring.is_idle());
            let got = records(&mut ring);
            assert_eq!(got.len(), 1);
            assert_eq!((got[0].0, got[0].1), (0, 7));
            assert_eq!(&got[0].2[..100], &body[..]);
            assert!(got[0].2[100..].iter().all(|b| *b == 0));
            assert_eq!(tail.load(), producer.state().head());

            // Fill, drop, drain: the tail the runner mirrors frees the ring.
            let capacity = region.layout().ring_data(ring_id).unwrap().1;
            let mut accepted = 0u64;
            loop {
                match producer.publish(&tail, 1, 0, &[0xAB; 4080]) {
                    Ok(_) => accepted += 1,
                    Err(PublishError::Ring(ProducerError::Full)) => break,
                    Err(other) => panic!("unexpected {other:?}"),
                }
            }
            assert_eq!(accepted, (capacity - 128) / 4096);
            for _ in 0..accepted {
                assert!(matches!(ring.poll().unwrap(), FeedPoll::Record(_)));
            }
            assert!(matches!(
                ring.poll().unwrap(),
                FeedPoll::Loss(loss) if loss.cause == LossCause::SequenceGap && loss.lost == 1
            ));
            ring.mirror_tail();
            assert!(producer.publish(&tail, 1, 0, &[0xAB; 4080]).is_ok());

            assert!(matches!(
                region.take_ring_producer(ring_id),
                Err(ShmError::Taken)
            ));
            assert!(matches!(runner.take_ring(ring_id), Err(ShmError::Taken)));
        }
        assert!(matches!(
            region.take_ring_producer(rings + 1),
            Err(ShmError::RingId)
        ));
        assert!(matches!(runner.take_ring(rings + 1), Err(ShmError::RingId)));
        assert!(matches!(
            session.ring_tail(rings + 1),
            Err(ShmError::RingId)
        ));
        assert!(matches!(runner.take_ring(u32::MAX), Err(ShmError::RingId)));
    }

    #[test]
    fn ring_producer_follows_sessions_and_rejects_stale_ones() {
        let region = region();
        let mut producer = region.take_ring_producer(2).unwrap();
        let first = region.new_session(1).unwrap();
        let first_runner = attach(&region, &first);
        let mut first_ring = first_runner.take_ring(2).unwrap();
        let first_tail = first.ring_tail(2).unwrap();
        assert_eq!(
            producer.publish(&first.ring_tail(1).unwrap(), 1, 0, &[]),
            Err(PublishError::WrongRing)
        );
        assert_eq!(producer.publish(&first_tail, 1, 0, &[1]), Ok(0));
        assert_eq!(records(&mut first_ring).len(), 1);

        // A new session: V is the same memory, R is fresh.
        let second = region.new_session(2).unwrap();
        let second_runner = attach(&region, &second);
        let mut second_ring = second_runner.take_ring(2).unwrap();
        let second_tail = second.ring_tail(2).unwrap();
        assert!(matches!(second_ring.poll().unwrap(), FeedPoll::Inactive));
        // A publisher that still holds the old session publishes under the
        // old epoch; the new consumer does not see it.
        assert_eq!(producer.publish(&first_tail, 1, 0, &[2]), Ok(1));
        assert!(matches!(second_ring.poll().unwrap(), FeedPoll::Inactive));
        assert_eq!(records(&mut first_ring).len(), 1);

        assert_eq!(producer.publish(&second_tail, 1, 0, &[3]), Ok(2));
        assert_eq!(producer.state().generation(), 2);
        let got = records(&mut second_ring);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].2[0]), (2, 3));
        assert!(matches!(first_ring.poll().unwrap(), FeedPoll::Stale));
        assert_eq!(
            producer.publish(&first_tail, 1, 0, &[4]),
            Err(PublishError::StaleSession)
        );
        assert_eq!(producer.state().next_seq(), 3);
        assert!(matches!(region.new_session(0), Err(ShmError::Generation)));
    }

    /// An accepted offer that is not committed is counted lost once: the
    /// sequence and the mirrored drop count advance, the head does not, and
    /// the mapped consumer reports the gap, as the first thing on a ring
    /// its session was just cut over to and before a later record. At the
    /// last sequence no offer is accepted, after the session checks, so
    /// there is never an accepted offer that cannot be counted.
    #[test]
    fn an_accepted_offer_is_counted_lost_once_and_never_at_the_last_sequence() {
        let region = region();
        let mut producer = region.take_ring_producer(2).unwrap();
        let session = region.new_session(1).unwrap();
        let runner = attach(&region, &session);
        let mut ring = runner.take_ring(2).unwrap();
        let tail = session.ring_tail(2).unwrap();
        let gap = |ring: &mut RunnerRing| {
            matches!(
                ring.poll().unwrap(),
                FeedPoll::Loss(loss) if loss.cause == LossCause::SequenceGap && loss.lost == 1
            )
        };

        {
            let mut record = producer.offer(&tail, 64).unwrap();
            record.append(&[1; 40]).unwrap();
        }
        assert_eq!(producer.count_lost(), Ok(()));
        let state = producer.state();
        assert_eq!((state.head(), state.next_seq(), state.dropped()), (0, 1, 1));
        assert_eq!(ring.dropped(), 1);
        assert!(gap(&mut ring));
        assert!(matches!(ring.poll().unwrap(), FeedPoll::Empty));

        assert!(producer.offer(&tail, 64).is_ok());
        assert_eq!(producer.count_lost(), Ok(()));
        assert_eq!(producer.publish(&tail, 7, 0, &[9]), Ok(2));
        assert!(gap(&mut ring));
        let got = records(&mut ring);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].1, got[0].2[0]), (2, 7, 9));
        assert_eq!(ring.dropped(), 2);

        // One sequence left: it can still be offered and counted lost.
        producer.producer.set_sequences_left(1);
        let head = producer.state().head();
        assert!(producer.offer(&tail, 64).is_ok());
        assert_eq!(producer.count_lost(), Ok(()));
        // None left: nothing is accepted, counted or moved.
        for _ in 0..2 {
            assert!(matches!(
                producer.offer(&tail, 64),
                Err(PublishError::Ring(ProducerError::SequenceExhausted))
            ));
            assert_eq!(producer.count_lost(), Err(ProducerError::SequenceExhausted));
            let state = producer.state();
            assert_eq!(
                (state.head(), state.next_seq(), state.dropped()),
                (head, u64::MAX, 3)
            );
            assert_eq!(ring.dropped(), 3);
        }
        // The session checks still come first: a newer session is cut over
        // to, and the old one is stale, before the sequence is looked at.
        let second = region.new_session(2).unwrap();
        assert!(matches!(
            producer.offer(&second.ring_tail(2).unwrap(), 64),
            Err(PublishError::Ring(ProducerError::SequenceExhausted))
        ));
        assert_eq!(producer.state().generation(), 2);
        assert!(matches!(
            producer.offer(&tail, 64),
            Err(PublishError::StaleSession)
        ));
    }

    /// The validator's feed producer over the mapped regions, cut over to a
    /// second session at a non-zero head. The zero of that session's
    /// untouched tail slot is not an invalid tail; once the slot has shown
    /// a valid one, a tail behind the accepted one is counted and is no
    /// progress, an equal one is neither, and a correct one gives room
    /// again. Nothing is dropped: `has_room` counts no record.
    #[test]
    fn feed_producer_counts_backward_tails_but_not_a_new_sessions_zero() {
        const RECORD: u64 = 4096;
        let region = region();
        let capacity = region.layout().feed_ring_bytes();
        let mut producer = region.take_ring_producer(0).unwrap();
        let first = region.new_session(1).unwrap();
        let first_runner = attach(&region, &first);
        let mut first_ring = first_runner.take_ring(0).unwrap();
        let first_tail = first.ring_tail(0).unwrap();
        for _ in 0..2 {
            producer.publish(&first_tail, 1, 0, &[1; 4080]).unwrap();
        }
        assert_eq!(records(&mut first_ring).len(), 2);
        let start = 2 * RECORD;

        // The second session starts at a non-zero head, on a fresh R.
        let second = region.new_session(2).unwrap();
        let second_runner = attach(&region, &second);
        let mut second_ring = second_runner.take_ring(0).unwrap();
        let tail = second.ring_tail(0).unwrap();
        let slot = RwU64::new(
            &second_runner.r,
            region.layout().ring_tail_offset(0).unwrap(),
        )
        .unwrap();
        let mut published = 0;
        while producer.has_room(&tail, 4096).unwrap() {
            producer.publish(&tail, 1, 0, &[2; 4080]).unwrap();
            published += 1;
        }
        assert_eq!(producer.state().generation(), 2);
        assert_eq!(producer.state().head(), start + capacity);
        // Puts `value` in the tail slot and asks for room, which loads it.
        let check = |producer: &mut RingProducer, value: u64, room: bool, invalid: u64| {
            slot.store_seq_cst(value);
            assert_eq!(producer.has_room(&tail, 4096), Ok(room), "tail {value}");
            assert_eq!(producer.state().invalid_tails(), invalid, "tail {value}");
        };
        // The slot has never been written.
        check(&mut producer, 0, false, 0);
        // Not zero and behind the start: counted, and not a first tail.
        check(&mut producer, RECORD, false, 1);
        check(&mut producer, 0, false, 1);
        // The start is what the new consumer mirrors first: no progress,
        // not invalid. A zero after it went backwards.
        check(&mut producer, start, false, 1);
        check(&mut producer, 0, false, 2);
        // The runner takes its first record and mirrors its tail: accepted,
        // and the room is used. The same tail again is no progress.
        assert!(matches!(second_ring.poll().unwrap(), FeedPoll::Record(_)));
        second_ring.mirror_tail();
        assert_eq!(tail.load(), start + RECORD);
        check(&mut producer, start + RECORD, true, 2);
        producer.publish(&tail, 1, 0, &[2; 4080]).unwrap();
        published += 1;
        check(&mut producer, start + RECORD, false, 2);
        // Backwards: counted, and the accepted tail stays in force.
        check(&mut producer, start, false, 3);
        check(&mut producer, start + RECORD, false, 3);
        // The runner takes everything else and mirrors its real tail.
        let got = records(&mut second_ring);
        assert_eq!(got.len(), published - 1);
        assert_eq!(got[0].0, 3);
        let head = producer.state().head();
        assert_eq!(tail.load(), head);
        check(&mut producer, head, true, 3);
        producer.publish(&tail, 1, 0, &[2; 4080]).unwrap();
        assert_eq!(producer.state().dropped(), 0);
        assert_eq!(records(&mut second_ring).len(), 1);
    }

    #[test]
    fn inbound_rings_and_tagged_tails() {
        let region = region();
        let mut inject_tail = region.take_inject_tail().unwrap();
        let mut query_tail = region.take_query_req_tail().unwrap();
        assert!(matches!(region.take_inject_tail(), Err(ShmError::Taken)));
        assert!(matches!(region.take_query_req_tail(), Err(ShmError::Taken)));

        for generation in 1..=2u64 {
            // Every session starts both rings at zero on both sides.
            let session = region.new_session(generation).unwrap();
            let runner = attach(&region, &session);
            let mut inject = runner.take_inject_producer().unwrap();
            let mut inject_in = session.take_inject_consumer().unwrap();
            assert!(matches!(
                runner.take_inject_producer(),
                Err(ShmError::Taken)
            ));
            assert!(matches!(
                session.take_inject_consumer(),
                Err(ShmError::Taken)
            ));
            assert_eq!(inject.state().head(), 0);
            assert_eq!(inject_in.tail(), 0);
            // The validator's tail still carries the previous generation.
            assert_eq!(inject.consumer_tail(), None);

            // Three 8 KiB records fit before the ring needs the tail.
            for seq in 0..3u64 {
                assert_eq!(
                    inject.publish(KIND_INJECT_REQUEST, 0, &[seq as u8; 8176]),
                    Ok(seq)
                );
            }
            assert!(inject.publish(KIND_INJECT_REQUEST, 0, &[9; 8176]).is_ok());
            assert_eq!(
                inject.publish(KIND_INJECT_REQUEST, 0, &[9; 8176]),
                Err(ProducerError::Full)
            );
            for seq in 0..3u64 {
                match inject_in.poll().unwrap() {
                    Poll::Record(view) => {
                        assert_eq!(view.header().seq, seq);
                        assert_eq!(view.header().len, 8192);
                        assert!(view.payload().iter().all(|b| u64::from(*b) == seq));
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
            assert!(inject_tail.publish(generation, inject_in.tail()));
            assert_eq!(inject.consumer_tail(), Some(3 * 8192));
            assert_eq!(inject.publish(KIND_INJECT_REQUEST, 0, &[5; 16]), Ok(5));

            let mut query = runner.take_query_req_producer().unwrap();
            let mut query_in = session.take_query_req_consumer().unwrap();
            assert_eq!(query.publish(KIND_GET_BANKS, 0, &[0; 16]), Ok(0));
            assert!(matches!(query_in.poll().unwrap(), Poll::Record(_)));
            assert!(query_tail.publish(generation, query_in.tail()));
            assert_eq!(query.consumer_tail(), Some(32));
            // The runner's producer refuses records above the ring's limit.
            assert_eq!(
                query.publish(KIND_GET_BANKS, 0, &[0; 4096]),
                Err(ProducerError::TooLarge)
            );
        }
    }

    #[test]
    fn hostile_runner_values_fault_without_reaching_other_memory() {
        let region = region();
        let session = region.new_session(1).unwrap();
        let runner = attach(&region, &session);
        let layout = *region.layout();
        let header = layout.inject_header_offset();
        let (data, bytes) = layout.inject_data();
        let head = RwU64::new(&runner.r, header + HDR_HEAD).unwrap();
        let raw = RwWords::new(&runner.r, data, bytes).unwrap();
        let put = |at: usize, len: u32, kind: u16, flags: u16, seq: u64| {
            assert!(
                raw.copy_in(
                    at,
                    &RecordHeader {
                        len,
                        kind,
                        flags,
                        seq
                    }
                    .to_words()
                )
            );
        };
        let mut consumer = session.take_inject_consumer().unwrap();

        // Cursor values.
        for bad in [8, bytes + 16, u64::MAX, u64::MAX - 15] {
            head.store_seq_cst(bad);
            assert!(consumer.poll().is_err(), "head {bad}");
        }
        // Record headers: lengths that point past the ring, the committed
        // span or the per-kind maximum; unknown kind; reserved flags.
        head.store_seq_cst(8192 + 16);
        for (len, kind, flags) in [
            (0xFFFF_FFF0, 1, 0),
            (bytes as u32 * 2, 1, 0),
            (8192 + 16, 1, 0),
            (8208 + 16, 1, 0),
            (0, 1, 0),
            (24, 1, 0),
            (32, 3, 0),
            (32, 0, 0),
            (32, 1, 1),
            (32, crate::ring::KIND_PAD, 0),
        ] {
            put(0, len, kind, flags, 0);
            assert!(consumer.poll().is_err(), "len {len} kind {kind}");
            assert_eq!(consumer.tail(), 0);
        }
        // A valid record is still accepted afterwards, from the same state.
        put(0, 32, 1, 0, 0);
        assert!(matches!(consumer.poll().unwrap(), Poll::Record(_)));

        // The query-request ring has its own kinds: kind 4 is a fault.
        let header = layout.query_req_header_offset();
        let (data, bytes) = layout.query_req_data();
        let head = RwU64::new(&runner.r, header + HDR_HEAD).unwrap();
        let raw = RwWords::new(&runner.r, data, bytes).unwrap();
        let mut consumer = session.take_query_req_consumer().unwrap();
        assert!(
            raw.copy_in(
                0,
                &RecordHeader {
                    len: 32,
                    kind: 4,
                    flags: 0,
                    seq: 0
                }
                .to_words()
            )
        );
        head.store_seq_cst(32);
        assert_eq!(consumer.poll().err(), Some(Fault::UnknownKind));
        assert!(
            raw.copy_in(
                0,
                &RecordHeader {
                    len: 4096 + 16,
                    kind: 2,
                    flags: 0,
                    seq: 0
                }
                .to_words()
            )
        );
        head.store_seq_cst(4096 + 16);
        assert_eq!(consumer.poll().err(), Some(Fault::BadLength));

        // A hostile feed tail is no progress for the validator's producer.
        let mut producer = region.take_ring_producer(0).unwrap();
        let tail = session.ring_tail(0).unwrap();
        let slot = RwU64::new(&runner.r, layout.ring_tail_offset(0).unwrap()).unwrap();
        let mut accepted = 0;
        while producer.publish(&tail, 1, 0, &[0; 4080]).is_ok() {
            accepted += 1;
        }
        assert!(accepted > 0);
        for bad in [u64::MAX, producer.state().head() + 16, 8] {
            slot.store_seq_cst(bad);
            assert_eq!(
                producer.publish(&tail, 1, 0, &[0; 4080]),
                Err(PublishError::Ring(ProducerError::Full))
            );
        }
        assert_eq!(producer.state().invalid_tails(), 3);
        slot.store_seq_cst(4096);
        assert!(producer.publish(&tail, 1, 0, &[0; 4080]).is_ok());
    }

    fn metadata(fd: BorrowedFd<'_>) -> std::fs::Metadata {
        std::fs::File::from(fd.try_clone_to_owned().unwrap())
            .metadata()
            .unwrap()
    }

    /// How many pages of `map` this process has page table entries for, and
    /// how many it spans. `None` if the kernel does not tell.
    fn present_pages(map: &Mapping) -> Option<(usize, usize)> {
        // SAFETY: plain system call.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        let pages = map.len.div_ceil(page);
        let mut entries = vec![0u8; pages * 8];
        let first = map.base.as_ptr().addr() / page;
        std::fs::File::open("/proc/self/pagemap")
            .and_then(|pagemap| pagemap.read_exact_at(&mut entries, first as u64 * 8))
            .map_err(|error| eprintln!("UNSUPPORTED on this host: pagemap ({error})"))
            .ok()?;
        // Bit 63 of an entry: the page is present.
        let present = entries
            .as_chunks::<8>()
            .0
            .iter()
            .filter(|entry| u64::from_ne_bytes(**entry) >> 63 == 1)
            .count();
        Some((present, pages))
    }

    #[test]
    fn allocation_and_read_touch_back_every_page() {
        let bytes = Layout::new(&small_config()).unwrap().r_bytes();
        let fd = memfd(c"mev-test", libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING).unwrap();
        set_len(fd.as_fd(), bytes).unwrap();
        assert_eq!(metadata(fd.as_fd()).blocks(), 0);
        allocate(fd.as_fd(), bytes).unwrap();
        assert!(metadata(fd.as_fd()).blocks() * 512 >= bytes);
        assert_eq!(file_len(fd.as_fd()).unwrap(), bytes);

        // A new mapping has no page table entries until its pages are
        // touched.
        let map = Mapping::new(fd.as_fd(), bytes, false).unwrap();
        let before = present_pages(&map);
        assert!(map.read_touch());
        if let (Some((before, _)), Some((after, pages))) = (before, present_pages(&map)) {
            assert_eq!(before, 0);
            assert_eq!(after, pages);
        }
    }

    #[test]
    fn a_new_session_region_is_allocated_and_populated() {
        let region = region();
        let session = region.new_session(1).unwrap();
        assert!(metadata(session.fd()).blocks() * 512 >= region.layout().r_bytes());
        if let Some((present, pages)) = present_pages(&session.map) {
            assert_eq!(present, pages);
        }
        assert!(!session.map.writable);
        if let Some(errno) = session.mlock_errno() {
            assert_ne!(errno, 0);
            eprintln!("UNSUPPORTED on this host: mlock of R (errno {errno})");
        }
    }

    #[test]
    fn interrupted_allocation_is_retried_a_bounded_number_of_times() {
        let run = |interrupts: u32, then: Result<(), i32>| {
            let mut calls = 0;
            let result = retry_interrupted(|| {
                calls += 1;
                if calls <= interrupts {
                    Err(libc::EINTR)
                } else {
                    then
                }
            });
            (result, calls)
        };
        assert_eq!(run(0, Ok(())), (Ok(()), 1));
        assert_eq!(run(3, Ok(())), (Ok(()), 4));
        assert_eq!(run(0, Err(libc::ENOSPC)), (Err(libc::ENOSPC), 1));
        assert_eq!(run(u32::MAX, Ok(())), (Err(libc::EINTR), ALLOCATE_ATTEMPTS));
    }

    #[test]
    fn noexec_seal_is_given_up_only_when_the_kernel_rejects_the_flag() {
        let plain = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        let noexec = plain | libc::MFD_NOEXEC_SEAL;
        let run = |first: Result<(), i32>, second: Result<(), i32>| {
            let mut calls = Vec::new();
            let result = with_noexec_seal(plain, |flags| {
                calls.push(flags);
                if calls.len() == 1 { first } else { second }
            });
            (result, calls)
        };
        assert_eq!(run(Ok(()), Ok(())), (Ok(()), vec![noexec]));
        assert_eq!(
            run(Err(libc::EINVAL), Ok(())),
            (Ok(()), vec![noexec, plain])
        );
        assert_eq!(
            run(Err(libc::EINVAL), Err(libc::EINVAL)),
            (Err(libc::EINVAL), vec![noexec, plain])
        );
        for errno in [libc::EPERM, libc::EACCES, libc::EMFILE, libc::ENOMEM] {
            assert_eq!(run(Err(errno), Ok(())), (Err(errno), vec![noexec]));
        }
    }

    #[test]
    fn regions_are_sealed_against_execution_where_supported() {
        // SAFETY: the name is a valid C string.
        let probe = unsafe {
            libc::memfd_create(
                c"mev-test".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_NOEXEC_SEAL,
            )
        };
        if probe < 0 {
            // Only a kernel that does not know the flag is a reason to skip.
            assert_eq!(last_errno(), libc::EINVAL, "memfd_create probe");
            eprintln!("UNSUPPORTED on this host: MFD_NOEXEC_SEAL");
            return;
        }
        // SAFETY: `probe` is a new descriptor that nothing else owns.
        drop(unsafe { OwnedFd::from_raw_fd(probe) });
        let region = region();
        let session = region.new_session(1).unwrap();
        for fd in [region.fd(), session.fd()] {
            assert_eq!(metadata(fd).mode() & 0o111, 0);
            assert_ne!(get_seals(fd).unwrap() & libc::F_SEAL_EXEC, 0);
        }
    }

    fn current_tid() -> libc::pid_t {
        // SAFETY: `gettid` has no preconditions.
        unsafe { libc::gettid() }
    }

    /// Receives `(thread, munmap result)` when this mapping of R is unmapped.
    fn watch_unmap(session: &SessionRegion) -> mpsc::Receiver<(libc::pid_t, libc::c_int)> {
        let (report, unmapped) = mpsc::channel();
        session.map.unmap_report.set(report).unwrap();
        unmapped
    }

    #[test]
    fn a_handle_dropped_last_on_another_thread_does_not_unmap() {
        let region = region();
        let session = region.new_session(1).unwrap();
        let unmapped = watch_unmap(&session);
        let tail = session.ring_tail(0).unwrap();
        let control = session.control().unwrap();
        drop(session);
        drop(control);
        // Still shared.
        assert_eq!(reclaim_session_mappings(), 0);

        thread::spawn(move || {
            assert_eq!(tail.load(), 0);
            drop(tail);
        })
        .join()
        .unwrap();
        assert_eq!(unmapped.try_recv(), Err(TryRecvError::Empty));
        // Another thread's sweep leaves it alone.
        assert_eq!(thread::spawn(reclaim_session_mappings).join().unwrap(), 0);
        assert_eq!(unmapped.try_recv(), Err(TryRecvError::Empty));

        assert_eq!(reclaim_session_mappings(), 1);
        assert_eq!(unmapped.try_recv(), Ok((current_tid(), 0)));
        assert_eq!(reclaim_session_mappings(), 0);
    }

    #[test]
    fn the_next_session_unmaps_a_replaced_one_on_the_creating_thread() {
        let region = region();
        let first = region.new_session(1).unwrap();
        let unmapped = watch_unmap(&first);
        thread::spawn(move || drop(first)).join().unwrap();
        assert_eq!(unmapped.try_recv(), Err(TryRecvError::Empty));

        let _second = region.new_session(2).unwrap();
        assert_eq!(unmapped.try_recv(), Ok((current_tid(), 0)));
    }

    #[test]
    fn an_exiting_creator_hands_shared_mappings_to_the_cleanup_thread() {
        // `join`, unlike the end of a scope, also waits for the thread's
        // destructors.
        let (creator, tail, unshared, shared) = thread::spawn(|| {
            let region = region();
            let first = region.new_session(1).unwrap();
            let second = region.new_session(2).unwrap();
            let unshared = watch_unmap(&first);
            let shared = watch_unmap(&second);
            let tail = second.ring_tail(0).unwrap();
            // Dropped here, but no sweep runs before the thread exits.
            drop((first, second));
            (current_tid(), tail, unshared, shared)
        })
        .join()
        .unwrap();

        // The exit unmapped what nothing else referred to, on the creator.
        assert_eq!(unshared.try_recv(), Ok((creator, 0)));
        assert_eq!(shared.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(tail.load(), 0);

        let dropper = thread::spawn(move || {
            drop(tail);
            current_tid()
        })
        .join()
        .unwrap();
        let (unmapper, result) = shared.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(result, 0);
        assert!(![creator, dropper, current_tid()].contains(&unmapper));
        let name = std::fs::read_to_string(format!("/proc/self/task/{unmapper}/comm"));
        assert_eq!(name.unwrap().trim_end(), "mevReclaim");
    }

    fn fail_releases(region: &ValidatorRegion, count: u32, errno: i32) {
        region.fail_next_releases(count, errno);
    }

    /// `before_create` runs once, after the limit let the admission
    /// through and before the creation, whether that then fails or not;
    /// a refusal by the limit never runs it.
    #[test]
    fn the_admission_hook_runs_past_the_limit_and_before_the_creation() {
        let region = region();
        let calls = std::cell::Cell::new(0);
        let admit = |generation, max| {
            region.admit_session_with(generation, max, || calls.set(calls.get() + 1))
        };
        region.fail_next_creates(1);
        assert!(matches!(
            admit(1, 1).outcome,
            Err(SessionRefusal::Shm(ShmError::Alloc))
        ));
        assert_eq!(calls.get(), 1, "before the creation that failed");
        let session = admit(1, 1).outcome.unwrap();
        assert_eq!(calls.get(), 2);

        fail_releases(&region, 1, libc::EOPNOTSUPP);
        drop(session);
        assert!(matches!(
            admit(2, 1).outcome,
            Err(SessionRefusal::Unreleased(_))
        ));
        assert_eq!(calls.get(), 2, "the limit refused first");
    }

    /// Design 23.2, the admission: one reclaim, whose count is returned,
    /// then the limit against the account as that reclaim left it, then the
    /// creation without another reclaim. A session retired by the
    /// admission's own reclaim counts against it.
    #[test]
    fn admission_reclaims_once_then_checks_then_creates() {
        let region = region();
        let admit = |generation, max| region.admit_session(generation, max);

        let first = admit(1, 1);
        assert_eq!(first.reclaimed, 0);
        let session = first.outcome.unwrap();
        assert_eq!(session.generation(), 1);

        // Its release will fail, in the next admission's reclaim: that
        // admission is refused with the account it compared, and creates
        // nothing.
        fail_releases(&region, 1, libc::EOPNOTSUPP);
        drop(session);
        let refused = admit(2, 1);
        assert_eq!(refused.reclaimed, 1, "the reclaim's count is returned");
        let account = ReleaseReport {
            released: 0,
            unreleased: 1,
            last_errno: Some(libc::EOPNOTSUPP),
        };
        assert!(matches!(
            refused.outcome,
            Err(SessionRefusal::Unreleased(report)) if report == account
        ));
        assert_eq!(region.release_report(), account);

        // Under a higher limit the same account admits; generation 0 is
        // refused as by `new_session`, after the reclaim.
        let second = admit(2, 2);
        assert_eq!(second.reclaimed, 0);
        let session = second.outcome.unwrap();
        assert!(matches!(
            admit(0, 2).outcome,
            Err(SessionRefusal::Shm(ShmError::Generation))
        ));
        // A live session is not retired by an admission.
        let third = admit(3, 2);
        assert_eq!(third.reclaimed, 0);
        drop((session, third.outcome.unwrap()));
        assert_eq!(reclaim_session_mappings(), 2);
        assert_eq!(region.release_report().released, 2);
    }

    /// Design 23.2, the accounting: a release is counted for the region the
    /// session belongs to, once, when its last reader has left; a refused
    /// one is counted as unreleased with its errno, stays counted, and the
    /// descriptor is closed all the same; another region's ledger is not
    /// touched.
    #[test]
    fn releases_are_accounted_per_region_and_failures_stay() {
        let region = region();
        let other = ValidatorRegion::create(&small_config(), &small_limits()).unwrap();
        assert_eq!(region.release_report(), ReleaseReport::default());

        // Released: unmapped first, then every block gone, size and seals
        // as they were.
        let session = region.new_session(1).unwrap();
        let unmapped = watch_unmap(&session);
        let keep = session.fd().try_clone_to_owned().unwrap();
        let seals = get_seals(keep.as_fd()).unwrap();
        let tail = session.ring_tail(0).unwrap();
        drop(session);
        assert_eq!(reclaim_session_mappings(), 0);
        assert_eq!(region.release_report(), ReleaseReport::default());
        assert!(metadata(keep.as_fd()).blocks() > 0, "kept under a reader");
        drop(tail);
        assert_eq!(reclaim_session_mappings(), 1);
        assert_eq!(unmapped.try_recv(), Ok((current_tid(), 0)));
        assert_eq!(metadata(keep.as_fd()).blocks(), 0);
        assert_eq!(file_len(keep.as_fd()).unwrap(), region.layout().r_bytes());
        assert_eq!(get_seals(keep.as_fd()).unwrap(), seals);
        assert_eq!(
            region.release_report(),
            ReleaseReport {
                released: 1,
                unreleased: 0,
                last_errno: None,
            }
        );

        // Refused twice: still unmapped and closed, counted with the errno.
        fail_releases(&region, 2, libc::EOPNOTSUPP);
        for generation in 2..=3 {
            let session = region.new_session(generation).unwrap();
            let unmapped = watch_unmap(&session);
            let keep = session.fd().try_clone_to_owned().unwrap();
            drop(session);
            assert_eq!(reclaim_session_mappings(), 1, "unmapped all the same");
            assert_eq!(unmapped.try_recv(), Ok((current_tid(), 0)));
            assert!(
                metadata(keep.as_fd()).blocks() > 0,
                "the injected failure does not punch"
            );
        }
        let failed = ReleaseReport {
            released: 1,
            unreleased: 2,
            last_errno: Some(libc::EOPNOTSUPP),
        };
        assert_eq!(region.release_report(), failed);

        // A later success does not clear the failures or their errno; the
        // implicit reclaim of `new_session` is accounted like any other.
        drop(region.new_session(4).unwrap());
        drop(region.new_session(5).unwrap());
        assert_eq!(reclaim_session_mappings(), 1);
        assert_eq!(
            region.release_report(),
            ReleaseReport {
                released: 3,
                ..failed
            }
        );
        assert_eq!(other.release_report(), ReleaseReport::default());
    }

    /// Design 23.2 on the implicit paths: a refused release is accounted
    /// when the creating thread exits and when the cleanup thread retires
    /// an orphaned region, not only in an explicit reclaim.
    #[test]
    fn releases_on_thread_exit_and_by_the_cleanup_thread_are_accounted() {
        let region = region();
        let (tail, shared) = thread::scope(|scope| {
            scope
                .spawn(|| {
                    let first = region.new_session(1).unwrap();
                    let second = region.new_session(2).unwrap();
                    let shared = watch_unmap(&second);
                    let tail = second.ring_tail(0).unwrap();
                    fail_releases(&region, 1, libc::ENOSYS);
                    drop((first, second));
                    (tail, shared)
                })
                .join()
                .unwrap()
        });
        // The creator's exit retired the unshared one: refused, accounted.
        assert_eq!(
            region.release_report(),
            ReleaseReport {
                released: 0,
                unreleased: 1,
                last_errno: Some(libc::ENOSYS),
            }
        );
        drop(tail);
        shared.recv_timeout(Duration::from_secs(20)).unwrap();
        // The release follows the unmap on the cleanup thread.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while region.release_report().released == 0 {
            assert!(std::time::Instant::now() < deadline, "not accounted");
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            region.release_report(),
            ReleaseReport {
                released: 1,
                unreleased: 1,
                last_errno: Some(libc::ENOSYS),
            }
        );
    }

    /// The release refuses a length that is not the file's, and a file a
    /// write seal protects, with the kernel's errno; nothing is punched.
    #[test]
    fn a_release_reports_the_errno_and_checks_the_length() {
        let bytes = 16 * 4096u64;
        let fd = memfd(c"mev-test", libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING).unwrap();
        set_len(fd.as_fd(), bytes).unwrap();
        allocate(fd.as_fd(), bytes).unwrap();
        assert_eq!(punch_all(fd.as_fd(), bytes - 4096), Err(libc::EINVAL));
        assert_eq!(punch_all(fd.as_fd(), 0), Err(libc::EINVAL));
        assert!(metadata(fd.as_fd()).blocks() * 512 >= bytes);
        assert_eq!(punch_all(fd.as_fd(), bytes), Ok(()));
        assert_eq!(metadata(fd.as_fd()).blocks(), 0);
        assert_eq!(file_len(fd.as_fd()).unwrap(), bytes);

        // What a kernel refusal looks like: a write-sealed file.
        allocate(fd.as_fd(), bytes).unwrap();
        add_seals(fd.as_fd(), libc::F_SEAL_WRITE).unwrap();
        assert_eq!(punch_all(fd.as_fd(), bytes), Err(libc::EPERM));
        assert!(metadata(fd.as_fd()).blocks() * 512 >= bytes);
    }

    #[test]
    fn attach_validates_before_mapping() {
        let region = region();
        let session = region.new_session(1).unwrap();
        let welcome = region.layout().welcome();
        let limits = *region.limits();
        let v = || region.fd().try_clone_to_owned().unwrap();
        let r = || session.fd().try_clone_to_owned().unwrap();

        assert!(RunnerRegions::attach(v(), r(), &welcome, &limits, 1).is_ok());
        assert!(matches!(
            RunnerRegions::attach(v(), r(), &welcome, &limits, 0),
            Err(ShmError::Generation)
        ));

        // A Welcome that is internally consistent but describes other files.
        let other = Layout::new(&LayoutConfig {
            feed_ring_count: 5,
            ..small_config()
        })
        .unwrap()
        .welcome();
        assert!(matches!(
            RunnerRegions::attach(v(), r(), &other, &limits, 1),
            Err(ShmError::Size { .. })
        ));
        // A Welcome whose offsets do not follow from its capacities.
        let mut bad = welcome;
        bad.inject_data_offset += 4096;
        assert!(matches!(
            RunnerRegions::attach(v(), r(), &bad, &limits, 1),
            Err(ShmError::Layout(LayoutError::Mismatch))
        ));
        let mut bad = welcome;
        bad.feed_ring_bytes = u64::MAX;
        assert!(matches!(
            RunnerRegions::attach(v(), r(), &bad, &limits, 1),
            Err(ShmError::Layout(LayoutError::RingBytes))
        ));
        // A budget above its hard cap; a large one within the cap is fine,
        // the rings bound what they carry.
        for record in [1 << 20, 2 << 20, 4 << 20] {
            let large_record = Limits {
                max_record_bytes: record,
                ..limits
            };
            assert!(
                RunnerRegions::attach(v(), r(), &welcome, &large_record, 1).is_ok(),
                "{record}"
            );
        }
        let huge_record = Limits {
            max_record_bytes: (4 << 20) + 1,
            ..limits
        };
        assert!(matches!(
            RunnerRegions::attach(v(), r(), &welcome, &huge_record, 1),
            Err(ShmError::Layout(LayoutError::Limits))
        ));

        // Swapped fds: R lacks V's write seal; V carries one R must not have.
        assert!(matches!(
            RunnerRegions::attach(r(), v(), &welcome, &limits, 1),
            Err(ShmError::Seals { .. })
        ));
        // An unsealed memfd of the right size is refused before any mapping.
        let unsealed = memfd(c"mev-test", libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING).unwrap();
        set_len(unsealed.as_fd(), welcome.v_bytes).unwrap();
        assert!(matches!(
            RunnerRegions::attach(unsealed, r(), &welcome, &limits, 1),
            Err(ShmError::Seals { .. })
        ));
        // A descriptor that is not a memfd at all.
        let not_memfd = std::fs::File::open("/dev/null").unwrap();
        assert!(matches!(
            RunnerRegions::attach(not_memfd.into(), r(), &welcome, &limits, 1),
            Err(ShmError::Os {
                op: "F_GET_SEALS",
                ..
            })
        ));
        // A correctly sealed and sized V without the magic.
        let blank = memfd(c"mev-test", libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING).unwrap();
        set_len(blank.as_fd(), welcome.v_bytes).unwrap();
        add_seals(blank.as_fd(), V_SEALS).unwrap();
        assert!(matches!(
            RunnerRegions::attach(blank, r(), &welcome, &limits, 1),
            Err(ShmError::Control)
        ));
    }

    #[test]
    fn control_words_cross_the_mappings_at_their_declared_widths() {
        let region = region();
        let session = region.new_session(1).unwrap();
        let runner = attach(&region, &session);
        let vc = region.control().unwrap();
        let sc = session.control().unwrap();
        let rc = runner.control().unwrap();

        vc.generation.store_seq_cst(0x1122_3344_5566_7788);
        vc.validator_state
            .store_seq_cst(crate::layout::VALIDATOR_STATE_LIVE);
        vc.inject_parked.store_seq_cst(1);
        vc.rings_high_watermark.store_seq_cst(5);
        vc.dropped_no_ring.store_seq_cst(u64::MAX);
        vc.dropped_events_contention.store_seq_cst(3);
        // 0 until the first store: "not stated".
        assert_eq!(rc.mirror_clock_ns.load_seq_cst(), 0);
        vc.mirror_clock_ns.store_seq_cst(0x99AA_BBCC_DDEE_FF00);
        vc.feed_wake.bump();
        vc.feed_wake.bump();
        assert_eq!(rc.generation.load_seq_cst(), 0x1122_3344_5566_7788);
        assert_eq!(rc.validator_state.load_seq_cst(), 1);
        assert_eq!(rc.inject_parked.load_seq_cst(), 1);
        assert_eq!(rc.rings_high_watermark.load_seq_cst(), 5);
        assert_eq!(rc.dropped_no_ring.load_seq_cst(), u64::MAX);
        assert_eq!(rc.dropped_events_contention.load_relaxed(), 3);
        assert_eq!(rc.mirror_clock_ns.load_seq_cst(), 0x99AA_BBCC_DDEE_FF00);
        assert_eq!(rc.feed_wake.snapshot(), 2);
        // Neighbouring fields are untouched: no store spilled over.
        assert_eq!(region.map.load64(0), Some(MAGIC));
        assert_eq!(region.map.load32(8), Some(API_VERSION));
        assert_eq!(region.map.load32(12), Some(LAYOUT_VERSION));
        assert_eq!(region.map.load64(56), Some(0));
        assert_eq!(region.map.load64(376), Some(0));
        assert_eq!(region.map.load64(392), Some(0));

        assert_eq!(sc.readiness(), Ok(Readiness::Pending));
        rc.announce_ready();
        rc.feed_parked.store_seq_cst(1);
        rc.heartbeat.store_seq_cst(77);
        rc.inject_wake.bump();
        assert_eq!(sc.readiness(), Ok(Readiness::Ready));
        assert_eq!(session.map.load32(0), Some(1));
        // `runner_ready` is the peer's word: undefined values are an error,
        // never readiness.
        for bad in [2, 0x100, u32::MAX] {
            rc.runner_ready.store_seq_cst(bad);
            assert_eq!(
                sc.readiness(),
                Err(ShmError::PeerValue {
                    field: "runner_ready",
                    value: u64::from(bad),
                })
            );
        }
        rc.runner_ready.store_seq_cst(0);
        assert_eq!(sc.readiness(), Ok(Readiness::Pending));
        assert_eq!(sc.feed_parked.load_seq_cst(), 1);
        assert_eq!(sc.heartbeat.load_seq_cst(), 77);
        assert_eq!(sc.inject_wake.snapshot(), 1);
        assert_eq!(session.map.load32(12), Some(0));

        // Futex words: a stale snapshot does not sleep, in either direction,
        // and a wake with nobody asleep reports zero.
        assert_eq!(rc.feed_wake.wait(1, 1_000_000_000), WaitOutcome::Mismatch);
        assert_eq!(sc.inject_wake.wait(0, 1_000_000_000), WaitOutcome::Mismatch);
        assert_eq!(rc.feed_wake.wait(2, 1_000_000), WaitOutcome::TimedOut);
        assert_eq!(sc.inject_wake.wait(1, 1_000_000), WaitOutcome::TimedOut);
        assert_eq!(vc.feed_wake.wake(1), Ok(0));
        assert_eq!(rc.inject_wake.wake(1), Ok(0));
    }

    fn feed_record(ring: &mut RunnerRing) -> (u64, Vec<u8>) {
        match ring.poll().unwrap() {
            FeedPoll::Record(view) => (view.header().seq, view.payload().to_vec()),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// The smallest rings the layout allows, in all directions, with a
    /// record budget that is neither aligned nor related to the ring sizes
    /// and with a zero account-copy budget.
    #[test]
    fn smallest_rings_carry_a_quarter_capacity_in_every_direction() {
        let config = LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 4096,
            inject_ring_bytes: 4096,
            query_ring_bytes: 4096,
        };
        let limits = Limits {
            max_account_bytes: 0,
            max_record_bytes: 262_147,
            ..Limits::default()
        };
        let region = ValidatorRegion::create(&config, &limits).unwrap();
        let session = region.new_session(1).unwrap();
        let runner = attach(&region, &session);
        assert_eq!(runner.limits().max_account_bytes, 0);
        assert_eq!(limits.ring_max_record(4096), 1024);

        // Validator to runner: an event ring and the query-response ring.
        for ring_id in [3, region.layout().query_rsp_ring_id()] {
            let mut producer = region.take_ring_producer(ring_id).unwrap();
            let tail = session.ring_tail(ring_id).unwrap();
            let mut ring = runner.take_ring(ring_id).unwrap();
            assert_eq!(
                producer.publish(&tail, 1, 0, &[1; 1009]),
                Err(PublishError::Ring(ProducerError::TooLarge))
            );
            // Many laps of maximum-length records.
            for seq in 0..16u64 {
                assert_eq!(producer.publish(&tail, 1, 0, &[seq as u8; 1008]), Ok(seq));
                let (got_seq, payload) = feed_record(&mut ring);
                assert_eq!(got_seq, seq);
                assert_eq!(payload.len(), 1008);
                assert!(payload.iter().all(|byte| u64::from(*byte) == seq));
                ring.mirror_tail();
            }
            assert_eq!(producer.state().dropped(), 0);
            assert_eq!(ring.dropped(), 0);
        }

        // Runner to validator: inject and query requests. The per-kind caps
        // (8192 and 4096) are above a quarter of these rings.
        let mut inject = runner.take_inject_producer().unwrap();
        let mut inject_in = session.take_inject_consumer().unwrap();
        let mut inject_tail = region.take_inject_tail().unwrap();
        let mut query = runner.take_query_req_producer().unwrap();
        let mut query_in = session.take_query_req_consumer().unwrap();
        let mut query_tail = region.take_query_req_tail().unwrap();
        assert_eq!(
            inject.publish(KIND_INJECT_REQUEST, 0, &[0; 1009]),
            Err(ProducerError::TooLarge)
        );
        assert_eq!(
            query.publish(KIND_GET_BANKS, 0, &[0; 1009]),
            Err(ProducerError::TooLarge)
        );
        for seq in 0..16u64 {
            assert_eq!(
                inject.publish(KIND_INJECT_REQUEST, 0, &[seq as u8; 1008]),
                Ok(seq)
            );
            match inject_in.poll().unwrap() {
                Poll::Record(view) => {
                    assert_eq!((view.header().seq, view.header().len), (seq, 1024));
                    assert!(view.payload().iter().all(|byte| u64::from(*byte) == seq));
                }
                other => panic!("unexpected {other:?}"),
            }
            assert!(inject_tail.publish(1, inject_in.tail()));

            assert_eq!(
                query.publish(KIND_GET_BANKS, 0, &[seq as u8; 1008]),
                Ok(seq)
            );
            match query_in.poll().unwrap() {
                Poll::Record(view) => {
                    assert_eq!((view.header().seq, view.header().len), (seq, 1024));
                }
                other => panic!("unexpected {other:?}"),
            }
            assert!(query_tail.publish(1, query_in.tail()));
        }

        // The validator's consumer applies the same effective maximum: a
        // record above a quarter of the ring is a fault although it is below
        // the kind's cap.
        let header = region.layout().inject_header_offset();
        let (data, bytes) = region.layout().inject_data();
        let head = RwU64::new(&runner.r, header.checked_add(HDR_HEAD).unwrap()).unwrap();
        let raw = RwWords::new(&runner.r, data, bytes).unwrap();
        let at = inject.state().head();
        assert_eq!(at % bytes, 0);
        assert!(
            raw.copy_in(
                0,
                &RecordHeader {
                    len: 1040,
                    kind: KIND_INJECT_REQUEST,
                    flags: 0,
                    seq: 16
                }
                .to_words()
            )
        );
        head.store_seq_cst(at + 1040);
        assert_eq!(inject_in.poll().err(), Some(Fault::BadLength));
    }

    #[test]
    fn unaligned_record_budget_rounds_down_on_both_sides() {
        let limits = Limits {
            max_account_bytes: 0,
            max_record_bytes: 1000,
            ..Limits::default()
        };
        let region = ValidatorRegion::create(&small_config(), &limits).unwrap();
        let session = region.new_session(1).unwrap();
        let runner = attach(&region, &session);
        let mut producer = region.take_ring_producer(0).unwrap();
        let tail = session.ring_tail(0).unwrap();
        let mut ring = runner.take_ring(0).unwrap();

        // 1000 rounds down to 992: 976 payload bytes after the header.
        assert_eq!(
            producer.publish(&tail, 1, 0, &[0; 977]),
            Err(PublishError::Ring(ProducerError::TooLarge))
        );
        assert_eq!(producer.publish(&tail, 1, 0, &[7; 976]), Ok(0));
        let (seq, payload) = feed_record(&mut ring);
        assert_eq!((seq, payload.len()), (0, 976));
        assert!(payload.iter().all(|byte| *byte == 7));

        // The budget does not touch the inbound rings: their kinds' caps do.
        let mut inject = runner.take_inject_producer().unwrap();
        assert_eq!(inject.publish(KIND_INJECT_REQUEST, 0, &[0; 8176]), Ok(0));
        assert_eq!(
            inject.publish(KIND_INJECT_REQUEST, 0, &[0; 8177]),
            Err(ProducerError::TooLarge)
        );
    }

    #[test]
    fn record_budget_below_a_header_disables_only_the_rings_it_governs() {
        for max_record_bytes in [0, 15] {
            let limits = Limits {
                max_record_bytes,
                ..Limits::default()
            };
            // The layout, the regions and the attach are all valid.
            let region = ValidatorRegion::create(&small_config(), &limits).unwrap();
            let session = region.new_session(1).unwrap();
            let runner = attach(&region, &session);
            let refused = ShmError::NoRecordFits {
                max_record_bytes: 0,
            };
            for ring_id in [0, region.layout().query_rsp_ring_id()] {
                // Refused on both sides, repeatably: the ring is not taken.
                for _ in 0..2 {
                    assert_eq!(region.take_ring_producer(ring_id).err(), Some(refused));
                    assert_eq!(runner.take_ring(ring_id).err(), Some(refused));
                }
            }
            // The inbound rings do not depend on that budget.
            let mut inject = runner.take_inject_producer().unwrap();
            let mut inject_in = session.take_inject_consumer().unwrap();
            assert_eq!(inject.publish(KIND_INJECT_REQUEST, 0, &[1; 100]), Ok(0));
            assert!(matches!(inject_in.poll().unwrap(), Poll::Record(_)));
            let mut query = runner.take_query_req_producer().unwrap();
            let mut query_in = session.take_query_req_consumer().unwrap();
            assert_eq!(query.publish(KIND_GET_BANKS, 0, &[]), Ok(0));
            assert!(matches!(query_in.poll().unwrap(), Poll::Record(_)));
        }
        // 16 is the smallest budget that carries a record: an empty one.
        let limits = Limits {
            max_record_bytes: 16,
            ..Limits::default()
        };
        let region = ValidatorRegion::create(&small_config(), &limits).unwrap();
        let session = region.new_session(1).unwrap();
        let runner = attach(&region, &session);
        let mut producer = region.take_ring_producer(0).unwrap();
        let tail = session.ring_tail(0).unwrap();
        let mut ring = runner.take_ring(0).unwrap();
        assert_eq!(
            producer.publish(&tail, 1, 0, &[0]),
            Err(PublishError::Ring(ProducerError::TooLarge))
        );
        assert_eq!(producer.publish(&tail, 1, 0, &[]), Ok(0));
        let (seq, payload) = feed_record(&mut ring);
        assert_eq!((seq, payload.len()), (0, 0));
    }

    /// Session handoff over real mappings: the global generation in V, a
    /// callback guard captured under the old session, a publisher that still
    /// holds the old session's tail, a runner that reports ready late, two
    /// separate R files, and a record held across all of it.
    #[test]
    fn handoff_with_old_guard_delayed_ready_and_held_record() {
        let region = region();
        let vc = region.control().unwrap();
        let mut producer = region.take_ring_producer(3).unwrap();
        let capacity = region.layout().ring_data(3).unwrap().1;

        // Session 1.
        let first = region.new_session(1).unwrap();
        let first_runner = attach(&region, &first);
        let first_sc = first.control().unwrap();
        let first_rc = first_runner.control().unwrap();
        let first_tail = first.ring_tail(3).unwrap();
        let mut first_ring = first_runner.take_ring(3).unwrap();
        vc.generation.store_seq_cst(1);
        assert_eq!(first_sc.readiness(), Ok(Readiness::Pending));
        first_rc.announce_ready();
        assert_eq!(first_sc.readiness(), Ok(Readiness::Ready));

        let body: Vec<u8> = (0..=255u8).collect();
        assert_eq!(producer.publish(&first_tail, 9, 0, &body), Ok(0));
        // The callback of session 1 holds this record: a private copy.
        let held = match first_ring.poll().unwrap() {
            FeedPoll::Record(view) => view,
            other => panic!("unexpected {other:?}"),
        };
        // Its guard: the generation it was entered under is still current.
        assert!(generation_is_current(&first_rc.generation, 1));

        // Handoff. A second, fresh R; the same V.
        let second = region.new_session(2).unwrap();
        let second_runner = attach(&region, &second);
        let second_sc = second.control().unwrap();
        let second_rc = second_runner.control().unwrap();
        let second_tail = second.ring_tail(3).unwrap();
        let mut second_ring = second_runner.take_ring(3).unwrap();
        assert_ne!(first.map.base, second.map.base);
        assert_ne!(first_runner.r.base, second_runner.r.base);
        assert_ne!(first_runner.v.base, second_runner.v.base);
        // The new R starts from zero whatever the old one holds.
        first_runner
            .take_ring(0)
            .unwrap()
            .tail
            .store_seq_cst(0x1230);
        assert_eq!(first.ring_tail(0).unwrap().load(), 0x1230);
        assert_eq!(second.ring_tail(0).unwrap().load(), 0);
        assert_eq!(second_tail.load(), 0);
        assert_eq!(second_sc.readiness(), Ok(Readiness::Pending));
        assert_eq!(first_sc.readiness(), Ok(Readiness::Ready));

        vc.generation.store_seq_cst(2);
        // The old guard now fails through either mapping of V; the new
        // session's passes.
        assert!(!generation_is_current(&first_rc.generation, 1));
        assert!(!generation_is_current(&second_rc.generation, 1));
        assert!(generation_is_current(&second_rc.generation, 2));
        assert!(generation_is_current(&first_rc.generation, 2));

        // A publisher that captured the old session before the handoff still
        // publishes under the old ring epoch: the new consumer sees nothing.
        assert_eq!(producer.publish(&first_tail, 9, 0, &[0xEE; 64]), Ok(1));
        assert_eq!(producer.state().generation(), 1);
        assert!(matches!(second_ring.poll().unwrap(), FeedPoll::Inactive));
        assert!(second_ring.is_idle());

        // The new session's first publish cuts the ring over, before its
        // runner reported ready; from then on the old capture is refused.
        assert_eq!(producer.publish(&second_tail, 9, 0, &[1; 64]), Ok(2));
        assert_eq!(producer.state().generation(), 2);
        assert_eq!(
            producer.publish(&first_tail, 9, 0, &[0xEE; 64]),
            Err(PublishError::StaleSession)
        );
        assert_eq!(second_sc.readiness(), Ok(Readiness::Pending));

        // The late runner becomes ready and consumes from the cutover on,
        // while the validator overwrites the whole ring more than once.
        second_rc.announce_ready();
        assert_eq!(second_sc.readiness(), Ok(Readiness::Ready));
        let (seq, payload) = feed_record(&mut second_ring);
        assert_eq!((seq, payload[0]), (2, 1));
        second_ring.mirror_tail();
        let laps = 2 * capacity / 4096 + 1;
        for index in 0..laps {
            assert_eq!(
                producer.publish(&second_tail, 9, 0, &[0x55; 4080]),
                Ok(3 + index)
            );
            let (seq, payload) = feed_record(&mut second_ring);
            assert_eq!(seq, 3 + index);
            assert!(payload.iter().all(|byte| *byte == 0x55));
            second_ring.mirror_tail();
        }
        assert!(producer.state().head() > 2 * capacity);
        assert_eq!(producer.state().dropped(), 0);

        // The record held since session 1 is unchanged.
        assert_eq!(held.header().seq, 0);
        assert_eq!(held.header().kind, 9);
        assert_eq!(&held.payload()[..256], &body[..]);
        assert!(held.payload()[256..].iter().all(|byte| *byte == 0));
        // Only now does the old consumer look again: its session is over.
        assert!(matches!(first_ring.poll().unwrap(), FeedPoll::Stale));
    }

    #[test]
    fn a_tail_of_another_region_cannot_move_a_ring() {
        let (region, other) = (region(), region());
        let session = region.new_session(1).unwrap();
        let foreign = other.new_session(7).unwrap();
        let mut producer = region.take_ring_producer(0).unwrap();
        let tail = session.ring_tail(0).unwrap();
        let foreign_tail = foreign.ring_tail(0).unwrap();

        // Before any session, and with a higher generation than any of ours.
        assert_eq!(
            producer.publish(&foreign_tail, 1, 0, &[1]),
            Err(PublishError::WrongRegion)
        );
        assert_eq!(
            producer.has_room(&foreign_tail, 16),
            Err(PublishError::WrongRegion)
        );
        assert!(matches!(
            producer.offer(&foreign_tail, 16),
            Err(PublishError::WrongRegion)
        ));
        assert_eq!(producer.state().generation(), 0);
        assert_eq!(producer.state().next_seq(), 0);
        assert_eq!(producer.state().dropped(), 0);

        assert_eq!(producer.publish(&tail, 1, 0, &[1]), Ok(0));
        assert_eq!(producer.state().generation(), 1);
        assert_eq!(
            producer.publish(&foreign_tail, 1, 0, &[1]),
            Err(PublishError::WrongRegion)
        );
        // Still serving our session 1, not the foreign generation 7.
        assert_eq!(producer.state().generation(), 1);
        assert_eq!(producer.publish(&tail, 1, 0, &[2]), Ok(1));

        // The other region's own producer accepts its own session.
        let mut other_producer = other.take_ring_producer(0).unwrap();
        assert_eq!(other_producer.publish(&foreign_tail, 1, 0, &[1]), Ok(0));
        assert_eq!(
            other_producer.publish(&tail, 1, 0, &[1]),
            Err(PublishError::WrongRegion)
        );
    }

    #[test]
    fn dropped_is_mirrored_per_ring_and_is_not_a_loss_source() {
        let region = region();
        let session = region.new_session(1).unwrap();
        let runner = attach(&region, &session);
        let mut producer = region.take_ring_producer(1).unwrap();
        let tail = session.ring_tail(1).unwrap();
        let mut ring = runner.take_ring(1).unwrap();
        let untouched = runner.take_ring(2).unwrap();
        assert_eq!(ring.dropped(), 0);

        let mut accepted = 0u64;
        while producer.publish(&tail, 1, 0, &[3; 4080]).is_ok() {
            accepted += 1;
        }
        for _ in 0..2 {
            assert_eq!(
                producer.publish(&tail, 1, 0, &[3; 4080]),
                Err(PublishError::Ring(ProducerError::Full))
            );
        }
        // Visible to the runner at once, per ring, before any poll.
        assert_eq!(producer.state().dropped(), 3);
        assert_eq!(ring.dropped(), 3);
        assert_eq!(untouched.dropped(), 0);

        // Loss is reported once, from the sequence numbers.
        let (mut delivered, mut losses, mut lost) = (0u64, 0u64, 0u64);
        loop {
            match ring.poll().unwrap() {
                FeedPoll::Record(_) => delivered += 1,
                FeedPoll::Loss(loss) => {
                    assert_eq!(loss.cause, LossCause::SequenceGap);
                    losses += 1;
                    lost += loss.lost;
                }
                FeedPoll::Empty => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!((delivered, losses, lost), (accepted, 1, 3));
        // Reading the counter again changes nothing and yields no loss.
        assert_eq!(ring.dropped(), 3);
        assert!(matches!(ring.poll().unwrap(), FeedPoll::Empty));
        assert!(ring.is_idle());
    }

    #[test]
    fn bookkeeping_follows_the_verified_files() {
        assert_eq!(taken_flags(4).unwrap().len(), 5);
        assert_eq!(taken_flags(0).unwrap().len(), 1);
        // A Welcome that claims rings the files do not have is refused on
        // the file sizes, before anything is sized from it.
        let region = region();
        let session = region.new_session(1).unwrap();
        let claimed = Layout::new(&LayoutConfig {
            feed_ring_count: 1024,
            ..small_config()
        })
        .unwrap()
        .welcome();
        assert!(matches!(
            RunnerRegions::attach(
                region.fd().try_clone_to_owned().unwrap(),
                session.fd().try_clone_to_owned().unwrap(),
                &claimed,
                region.limits(),
                1,
            ),
            Err(ShmError::Size { .. })
        ));
        // A length this process cannot map is its own error.
        assert!(matches!(
            Mapping::new(region.fd(), u64::MAX, false),
            Err(ShmError::AddressSpace)
        ));
    }
}
