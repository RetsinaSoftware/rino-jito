//! Physical layout of the two shared regions (design 4.1 and 15.2).
//!
//! ```text
//! V: [ VControl 4 KiB ][ K+1 ring headers x 128 B ] .. [ ring 0 ] .. [ ring K-1 ][ query rsp ring ]
//! R: [ RControl 4 KiB ][ K+1 tail slots x 128 B ][ inject hdr ][ query req hdr ] .. [ inject ring ][ query req ring ]
//! ```
//!
//! Every data area starts on a 2 MiB boundary and file sizes are multiples of
//! 2 MiB. Ring id K is the query-response ring. The `#[repr(C)]` types here
//! are declarations: they pin sizes and offsets at compile time and are never
//! instantiated over shared memory, which is only accessed through the
//! capability handles in [`crate::shm`] at the offsets asserted below.
//!
//! A [`Layout`] can only be built by [`Layout::new`] or
//! [`Layout::from_welcome`], both of which validate the capacities and
//! recompute every offset with checked arithmetic. `from_welcome`, the
//! runner's side, also holds the peer's layout to the local
//! [`RunnerLayoutLimits`].

use {
    crate::ring::{KindLimits, MIN_CAPACITY_BYTES},
    core::{
        mem::{offset_of, size_of},
        sync::atomic::{AtomicU32, AtomicU64},
    },
    std::sync::OnceLock,
};

/// `b"RINOMEV2"`, little-endian, in Hello and at offset 0 of V.
pub const MAGIC: u64 = u64::from_le_bytes(*b"RINOMEV2");
pub const API_VERSION: u32 = 1;
pub const LAYOUT_VERSION: u32 = 1;

/// Size of `VControl` and of `RControl`.
pub const CONTROL_BYTES: u64 = 4096;
/// Size of a ring header slot and of a tail slot.
pub const SLOT_BYTES: u64 = 128;
/// Alignment of every data area and of both file sizes.
pub const AREA_ALIGN: u64 = 2 * 1024 * 1024;

/// K is at least 4: rings 0 to 3 have fixed owners (K = 4 has no pool). The
/// format sets no upper bound on K or on a capacity; a layout is valid when
/// its arithmetic does not overflow and its sizes are representable as a
/// file offset. What a host accepts is a local matter: the validator decides
/// when it creates the files, and the runner holds a Welcome to its
/// [`RunnerLayoutLimits`] before it sizes anything from it.
pub const MIN_FEED_RINGS: u32 = 4;

/// Ring ids with a fixed owner (design 4.4). Ring id K is the query-response
/// ring.
pub const RING_STATUS: u32 = 0;
pub const RING_INJECT_RESULTS: u32 = 1;
pub const RING_STANDALONE_STORES: u32 = 2;
pub const RING_EVENTS: u32 = 3;
pub const FIRST_POOL_RING: u32 = 4;

/// `VControl.validator_state` values.
pub const VALIDATOR_STATE_LIVE: u32 = 1;
pub const VALIDATOR_STATE_DETACHED: u32 = 2;

/// Record kinds are local to a ring (design 15.4).
pub const KIND_INJECT_REQUEST: u16 = 1;
/// From protocol minor 6 (`control::inject_kind_since_minor`, ABI 1.2).
pub const KIND_GATE_DECISION: u16 = 2;
pub const KIND_GET_ACCOUNTS: u16 = 1;
pub const KIND_GET_BANKS: u16 = 2;
/// From protocol minor 2 (`control::query_kind_since_minor`).
pub const KIND_GET_CHANGED_ACCOUNTS: u16 = 3;

/// Per-kind maximum record lengths of the inbound rings, header included
/// (design 4.2). The effective maximum on a ring is also bounded by a quarter
/// of its capacity, see [`effective_max_record`].
pub const INJECT_MAX_RECORD_BYTES: u32 = 8192;
pub const QUERY_REQ_MAX_RECORD_BYTES: u32 = 4096;

/// Largest record length (header included) a ring of `capacity_bytes` carries
/// for a kind whose cap is `cap_bytes`: `min(cap, capacity / 4)` rounded down
/// to the 16-byte record alignment (design 4.2). Both sides derive it from
/// the same Welcome values. A result below 16 means no record fits.
pub fn effective_max_record(cap_bytes: u32, capacity_bytes: u64) -> u32 {
    let quarter = u32::try_from(capacity_bytes / 4).unwrap_or(u32::MAX);
    cap_bytes.min(quarter) & !15
}

/// Hard caps of the validator budgets (design 4.5).
pub const MAX_ACCOUNT_BYTES_CAP: u32 = 1 << 20;
pub const MAX_RECORD_BYTES_CAP: u32 = 4 << 20;
pub const MAX_COMMIT_CALL_BYTES_CAP: u32 = 4 << 20;

/// A generation-tagged tail on its own 128-byte line.
#[repr(C, align(128))]
pub struct TaggedTailLine {
    pub tail: AtomicU64,
    pub generation: AtomicU64,
    pub _reserved: [u8; 112],
}

/// The clock of the mirrored words, on its own 128-byte line: it is written
/// on every round of the thread that mirrors them.
#[repr(C, align(128))]
pub struct MirrorClockLine {
    pub clock_ns: AtomicU64,
    pub _reserved: [u8; 120],
}

/// Validator-written control page at offset 0 of V.
#[repr(C, align(4096))]
pub struct VControl {
    pub magic: u64,
    pub api_version: u32,
    pub layout_version: u32,
    pub generation: AtomicU64,
    pub validator_state: AtomicU32,
    pub feed_wake_seq: AtomicU32,
    pub inject_parked: AtomicU32,
    pub rings_high_watermark: AtomicU32,
    pub dropped_no_ring: AtomicU64,
    pub dropped_events_contention: AtomicU64,
    pub _reserved0: [u8; 72],
    pub inject_tail: TaggedTailLine,
    pub query_req_tail: TaggedTailLine,
    /// M: `rings_high_watermark`, `dropped_no_ring` and
    /// `dropped_events_contention` hold at least what was true at this
    /// `CLOCK_MONOTONIC` time. 0: the validator does not say (it was built
    /// before the word existed, or no round has run).
    pub mirror_clock: MirrorClockLine,
    pub _reserved1: [u8; 3584],
}

/// Runner-written control page at offset 0 of R.
#[repr(C, align(4096))]
pub struct RControl {
    pub runner_ready: AtomicU32,
    pub feed_parked: AtomicU32,
    pub inject_wake_seq: AtomicU32,
    pub _reserved0: u32,
    pub heartbeat: AtomicU64,
    pub _reserved1: [u8; 4072],
}

/// Producer mirror of one feed ring (and of the query-response ring), in V.
#[repr(C, align(128))]
pub struct FeedRingHeader {
    pub head: AtomicU64,
    pub next_seq: AtomicU64,
    pub dropped: AtomicU64,
    pub epoch_start_head: AtomicU64,
    pub epoch_start_seq: AtomicU64,
    pub epoch_gen: AtomicU64,
    pub _reserved: [u8; 80],
}

/// Consumer tail of one feed ring (and of the query-response ring), in R.
#[repr(C, align(128))]
pub struct TailSlot {
    pub tail: AtomicU64,
    pub _reserved: [u8; 120],
}

/// Producer mirror of the inject ring or the query-request ring, in R.
#[repr(C, align(128))]
pub struct InboundRingHeader {
    pub head: AtomicU64,
    pub next_seq: AtomicU64,
    pub dropped: AtomicU64,
    pub _reserved: [u8; 104],
}

pub const V_MAGIC: u64 = 0;
pub const V_API_VERSION: u64 = 8;
pub const V_LAYOUT_VERSION: u64 = 12;
pub const V_GENERATION: u64 = 16;
pub const V_VALIDATOR_STATE: u64 = 24;
pub const V_FEED_WAKE_SEQ: u64 = 28;
pub const V_INJECT_PARKED: u64 = 32;
pub const V_RINGS_HIGH_WATERMARK: u64 = 36;
pub const V_DROPPED_NO_RING: u64 = 40;
pub const V_DROPPED_EVENTS_CONTENTION: u64 = 48;
pub const V_INJECT_TAIL: u64 = 128;
pub const V_QUERY_REQ_TAIL: u64 = 256;
pub const V_MIRROR_CLOCK_NS: u64 = 384;
pub const TAGGED_TAIL: u64 = 0;
pub const TAGGED_GENERATION: u64 = 8;

pub const R_RUNNER_READY: u64 = 0;
pub const R_FEED_PARKED: u64 = 4;
pub const R_INJECT_WAKE_SEQ: u64 = 8;
pub const R_HEARTBEAT: u64 = 16;

pub const HDR_HEAD: u64 = 0;
pub const HDR_NEXT_SEQ: u64 = 8;
pub const HDR_DROPPED: u64 = 16;
pub const HDR_EPOCH_START_HEAD: u64 = 24;
pub const HDR_EPOCH_START_SEQ: u64 = 32;
pub const HDR_EPOCH_GEN: u64 = 40;
pub const SLOT_TAIL: u64 = 0;

const _: () = {
    assert!(size_of::<VControl>() as u64 == CONTROL_BYTES);
    assert!(offset_of!(VControl, magic) as u64 == V_MAGIC);
    assert!(offset_of!(VControl, api_version) as u64 == V_API_VERSION);
    assert!(offset_of!(VControl, layout_version) as u64 == V_LAYOUT_VERSION);
    assert!(offset_of!(VControl, generation) as u64 == V_GENERATION);
    assert!(offset_of!(VControl, validator_state) as u64 == V_VALIDATOR_STATE);
    assert!(offset_of!(VControl, feed_wake_seq) as u64 == V_FEED_WAKE_SEQ);
    assert!(offset_of!(VControl, inject_parked) as u64 == V_INJECT_PARKED);
    assert!(offset_of!(VControl, rings_high_watermark) as u64 == V_RINGS_HIGH_WATERMARK);
    assert!(offset_of!(VControl, dropped_no_ring) as u64 == V_DROPPED_NO_RING);
    assert!(offset_of!(VControl, dropped_events_contention) as u64 == V_DROPPED_EVENTS_CONTENTION);
    assert!(offset_of!(VControl, _reserved0) == 56);
    assert!(offset_of!(VControl, inject_tail) as u64 == V_INJECT_TAIL);
    assert!(offset_of!(VControl, query_req_tail) as u64 == V_QUERY_REQ_TAIL);
    assert!(offset_of!(VControl, mirror_clock) as u64 == V_MIRROR_CLOCK_NS);
    assert!(offset_of!(VControl, _reserved1) == 512);

    assert!(size_of::<MirrorClockLine>() as u64 == SLOT_BYTES);
    assert!(offset_of!(MirrorClockLine, clock_ns) == 0);
    assert!(offset_of!(MirrorClockLine, _reserved) == 8);

    assert!(size_of::<TaggedTailLine>() as u64 == SLOT_BYTES);
    assert!(offset_of!(TaggedTailLine, tail) as u64 == TAGGED_TAIL);
    assert!(offset_of!(TaggedTailLine, generation) as u64 == TAGGED_GENERATION);
    assert!(offset_of!(TaggedTailLine, _reserved) == 16);

    assert!(size_of::<RControl>() as u64 == CONTROL_BYTES);
    assert!(offset_of!(RControl, runner_ready) as u64 == R_RUNNER_READY);
    assert!(offset_of!(RControl, feed_parked) as u64 == R_FEED_PARKED);
    assert!(offset_of!(RControl, inject_wake_seq) as u64 == R_INJECT_WAKE_SEQ);
    assert!(offset_of!(RControl, _reserved0) == 12);
    assert!(offset_of!(RControl, heartbeat) as u64 == R_HEARTBEAT);
    assert!(offset_of!(RControl, _reserved1) == 24);

    assert!(size_of::<FeedRingHeader>() as u64 == SLOT_BYTES);
    assert!(offset_of!(FeedRingHeader, head) as u64 == HDR_HEAD);
    assert!(offset_of!(FeedRingHeader, next_seq) as u64 == HDR_NEXT_SEQ);
    assert!(offset_of!(FeedRingHeader, dropped) as u64 == HDR_DROPPED);
    assert!(offset_of!(FeedRingHeader, epoch_start_head) as u64 == HDR_EPOCH_START_HEAD);
    assert!(offset_of!(FeedRingHeader, epoch_start_seq) as u64 == HDR_EPOCH_START_SEQ);
    assert!(offset_of!(FeedRingHeader, epoch_gen) as u64 == HDR_EPOCH_GEN);
    assert!(offset_of!(FeedRingHeader, _reserved) == 48);

    assert!(size_of::<TailSlot>() as u64 == SLOT_BYTES);
    assert!(offset_of!(TailSlot, tail) as u64 == SLOT_TAIL);
    assert!(offset_of!(TailSlot, _reserved) == 8);

    assert!(size_of::<InboundRingHeader>() as u64 == SLOT_BYTES);
    assert!(offset_of!(InboundRingHeader, head) as u64 == HDR_HEAD);
    assert!(offset_of!(InboundRingHeader, next_seq) as u64 == HDR_NEXT_SEQ);
    assert!(offset_of!(InboundRingHeader, dropped) as u64 == HDR_DROPPED);
    assert!(offset_of!(InboundRingHeader, _reserved) == 24);
};

/// Why a layout, a Welcome or a set of limits was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// `feed_ring_count` below [`MIN_FEED_RINGS`].
    RingCount,
    /// A ring capacity is not a power of two of at least 4096 bytes.
    RingBytes,
    /// An offset or size overflows, or a region size is not representable as
    /// a file offset.
    TooLarge,
    /// `layout_version` is not [`LAYOUT_VERSION`].
    Version,
    /// A Welcome field differs from the value recomputed from the capacities.
    Mismatch,
    /// A limit is exceeded: a budget is above its hard cap (design 4.5), or
    /// a Welcome that is consistent in itself claims more feed rings or a
    /// larger region than the runner's [`RunnerLayoutLimits`] allow.
    Limits,
}

/// What this runner process accepts from a Welcome, however consistent the
/// Welcome is: the bound on everything the runner sizes from peer-stated
/// values (design 17.7).
///
/// The limits are one value per process, fixed by whichever comes first:
/// a successful [`RunnerLayoutLimits::install`], or the first read. A read
/// is a call of [`RunnerLayoutLimits::current`] or of
/// [`Layout::from_welcome`], whatever the latter returns, and so also of
/// [`crate::control::Welcome::validate`] once it gets past the generation
/// and of `crate::shm::RunnerRegions::attach` likewise; a first read fixes
/// the defaults. A runner that wants other values therefore installs them
/// at startup, before it handles a Welcome. The validator side
/// ([`Layout::new`], creating the regions, building a Welcome) never reads
/// the limits, and the wire format is not affected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunnerLayoutLimits {
    /// Largest accepted `feed_ring_count` (K, inclusive; the query-response
    /// ring is not counted).
    pub max_feed_rings: u32,
    /// Largest accepted size of V and of R, each on its own, in bytes
    /// (inclusive).
    pub max_region_bytes: u64,
}

impl Default for RunnerLayoutLimits {
    /// 1024 feed rings and 16 GiB per region.
    fn default() -> Self {
        Self {
            max_feed_rings: 1024,
            max_region_bytes: 16 << 30,
        }
    }
}

static RUNNER_LAYOUT_LIMITS: OnceLock<RunnerLayoutLimits> = OnceLock::new();

impl RunnerLayoutLimits {
    /// Makes `self` the limits of this process. Returns `Err(self)`, and
    /// leaves the limits in effect as they are, if they were already fixed
    /// by an earlier `install` or by a first read (see the type's docs).
    pub fn install(self) -> Result<(), Self> {
        RUNNER_LAYOUT_LIMITS.set(self)
    }

    /// The limits in effect: the installed ones, else the defaults. If
    /// none were installed, this call fixes the defaults and every later
    /// [`RunnerLayoutLimits::install`] fails.
    pub fn current() -> Self {
        *RUNNER_LAYOUT_LIMITS.get_or_init(Self::default)
    }

    fn admits(&self, layout: &Layout) -> bool {
        layout.feed_ring_count() <= self.max_feed_rings
            && layout.v_bytes() <= self.max_region_bytes
            && layout.r_bytes() <= self.max_region_bytes
    }
}

/// Capacities chosen by the validator (`--mev-feed-rings`,
/// `--mev-feed-ring-bytes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutConfig {
    pub feed_ring_count: u32,
    pub feed_ring_bytes: u64,
    pub inject_ring_bytes: u64,
    pub query_ring_bytes: u64,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            feed_ring_count: 64,
            feed_ring_bytes: 16 << 20,
            inject_ring_bytes: 1 << 20,
            query_ring_bytes: 8 << 20,
        }
    }
}

/// The layout part of the Welcome payload, in wire order (design 15.2). Plain
/// data: it is what a peer sent, or what goes on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WelcomeLayout {
    pub layout_version: u32,
    pub feed_ring_count: u32,
    pub v_bytes: u64,
    pub r_bytes: u64,
    pub feed_ring_bytes: u64,
    pub inject_ring_bytes: u64,
    pub query_ring_bytes: u64,
    pub feed_headers_offset: u64,
    pub feed_data_offset: u64,
    pub feed_stride: u64,
    pub feed_tails_offset: u64,
    pub inject_header_offset: u64,
    pub inject_data_offset: u64,
    pub query_req_header_offset: u64,
    pub query_req_data_offset: u64,
    pub query_rsp_data_offset: u64,
}

/// A validated layout. Private state of each side; never read back from
/// shared memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout(WelcomeLayout);

fn align_up(value: u64) -> Result<u64, LayoutError> {
    let mask = AREA_ALIGN.wrapping_sub(1);
    value
        .checked_add(mask)
        .map(|v| v & !mask)
        .ok_or(LayoutError::TooLarge)
}

fn add(a: u64, b: u64) -> Result<u64, LayoutError> {
    a.checked_add(b).ok_or(LayoutError::TooLarge)
}

fn mul(a: u64, b: u64) -> Result<u64, LayoutError> {
    a.checked_mul(b).ok_or(LayoutError::TooLarge)
}

fn check_ring_bytes(bytes: u64) -> Result<(), LayoutError> {
    if !bytes.is_power_of_two() || bytes < MIN_CAPACITY_BYTES {
        return Err(LayoutError::RingBytes);
    }
    Ok(())
}

fn check_file_size(bytes: u64) -> Result<u64, LayoutError> {
    // `off_t` is 64-bit signed on every supported target.
    i64::try_from(bytes)
        .map(|_| bytes)
        .map_err(|_| LayoutError::TooLarge)
}

impl Layout {
    /// Computes the layout for `config`.
    pub fn new(config: &LayoutConfig) -> Result<Self, LayoutError> {
        let rings = config.feed_ring_count;
        if rings < MIN_FEED_RINGS {
            return Err(LayoutError::RingCount);
        }
        check_ring_bytes(config.feed_ring_bytes)?;
        check_ring_bytes(config.inject_ring_bytes)?;
        check_ring_bytes(config.query_ring_bytes)?;
        let slots = add(u64::from(rings), 1)?;
        let table = mul(slots, SLOT_BYTES)?;

        let feed_headers_offset = CONTROL_BYTES;
        let feed_data_offset = align_up(add(feed_headers_offset, table)?)?;
        let feed_stride = align_up(config.feed_ring_bytes)?;
        let query_rsp_data_offset = add(feed_data_offset, mul(feed_stride, u64::from(rings))?)?;
        let v_bytes = check_file_size(align_up(add(
            query_rsp_data_offset,
            config.query_ring_bytes,
        )?)?)?;

        let feed_tails_offset = CONTROL_BYTES;
        let inject_header_offset = add(feed_tails_offset, table)?;
        let query_req_header_offset = add(inject_header_offset, SLOT_BYTES)?;
        let inject_data_offset = align_up(add(query_req_header_offset, SLOT_BYTES)?)?;
        let query_req_data_offset = align_up(add(inject_data_offset, config.inject_ring_bytes)?)?;
        let r_bytes = check_file_size(align_up(add(
            query_req_data_offset,
            config.query_ring_bytes,
        )?)?)?;

        Ok(Self(WelcomeLayout {
            layout_version: LAYOUT_VERSION,
            feed_ring_count: rings,
            v_bytes,
            r_bytes,
            feed_ring_bytes: config.feed_ring_bytes,
            inject_ring_bytes: config.inject_ring_bytes,
            query_ring_bytes: config.query_ring_bytes,
            feed_headers_offset,
            feed_data_offset,
            feed_stride,
            feed_tails_offset,
            inject_header_offset,
            inject_data_offset,
            query_req_header_offset,
            query_req_data_offset,
            query_rsp_data_offset,
        }))
    }

    /// Validates a peer's Welcome: the capacities are checked, every offset
    /// and both sizes are recomputed in constant time with checked
    /// arithmetic, and any difference is rejected. A Welcome that is
    /// consistent is then held to [`RunnerLayoutLimits::current`]: more feed
    /// rings, or a larger V or R, than this process accepts is
    /// [`LayoutError::Limits`]. Nothing is mapped or allocated here,
    /// whatever the ring count says, and a caller sizes things only from
    /// the layout this returns.
    ///
    /// Every call reads the limits before it looks at `welcome`, so the
    /// first one fixes them for the process, also when it returns an
    /// error; see [`RunnerLayoutLimits`].
    pub fn from_welcome(welcome: &WelcomeLayout) -> Result<Self, LayoutError> {
        Self::from_welcome_within(welcome, &RunnerLayoutLimits::current())
    }

    /// [`Layout::from_welcome`] under explicit limits: the geometry first,
    /// so that a malformed Welcome is reported as such, then the limits.
    fn from_welcome_within(
        welcome: &WelcomeLayout,
        limits: &RunnerLayoutLimits,
    ) -> Result<Self, LayoutError> {
        if welcome.layout_version != LAYOUT_VERSION {
            return Err(LayoutError::Version);
        }
        let layout = Self::new(&LayoutConfig {
            feed_ring_count: welcome.feed_ring_count,
            feed_ring_bytes: welcome.feed_ring_bytes,
            inject_ring_bytes: welcome.inject_ring_bytes,
            query_ring_bytes: welcome.query_ring_bytes,
        })?;
        if layout.0 != *welcome {
            return Err(LayoutError::Mismatch);
        }
        if !limits.admits(&layout) {
            return Err(LayoutError::Limits);
        }
        Ok(layout)
    }

    /// The values that go into the Welcome payload.
    pub fn welcome(&self) -> WelcomeLayout {
        self.0
    }

    /// K: the number of feed rings. Ring id K is the query-response ring.
    pub fn feed_ring_count(&self) -> u32 {
        self.0.feed_ring_count
    }

    /// Ring id of the query-response ring.
    pub fn query_rsp_ring_id(&self) -> u32 {
        self.0.feed_ring_count
    }

    pub fn v_bytes(&self) -> u64 {
        self.0.v_bytes
    }

    pub fn r_bytes(&self) -> u64 {
        self.0.r_bytes
    }

    pub fn feed_ring_bytes(&self) -> u64 {
        self.0.feed_ring_bytes
    }

    pub fn inject_ring_bytes(&self) -> u64 {
        self.0.inject_ring_bytes
    }

    pub fn query_ring_bytes(&self) -> u64 {
        self.0.query_ring_bytes
    }

    fn slot(&self, base: u64, ring_id: u32) -> Option<u64> {
        if ring_id > self.0.feed_ring_count {
            return None;
        }
        u64::from(ring_id)
            .checked_mul(SLOT_BYTES)
            .and_then(|offset| base.checked_add(offset))
    }

    /// Offset in V of the header of ring `ring_id` (`0..=K`).
    pub fn ring_header_offset(&self, ring_id: u32) -> Option<u64> {
        self.slot(self.0.feed_headers_offset, ring_id)
    }

    /// Offset in R of the tail slot of ring `ring_id` (`0..=K`).
    pub fn ring_tail_offset(&self, ring_id: u32) -> Option<u64> {
        self.slot(self.0.feed_tails_offset, ring_id)
    }

    /// Offset in V and capacity of the data area of ring `ring_id` (`0..=K`).
    pub fn ring_data(&self, ring_id: u32) -> Option<(u64, u64)> {
        let rings = self.0.feed_ring_count;
        if ring_id == rings {
            return Some((self.0.query_rsp_data_offset, self.0.query_ring_bytes));
        }
        if ring_id > rings {
            return None;
        }
        let offset = u64::from(ring_id)
            .checked_mul(self.0.feed_stride)
            .and_then(|offset| self.0.feed_data_offset.checked_add(offset))?;
        Some((offset, self.0.feed_ring_bytes))
    }

    pub fn inject_header_offset(&self) -> u64 {
        self.0.inject_header_offset
    }

    /// Offset in R and capacity of the inject ring.
    pub fn inject_data(&self) -> (u64, u64) {
        (self.0.inject_data_offset, self.0.inject_ring_bytes)
    }

    pub fn query_req_header_offset(&self) -> u64 {
        self.0.query_req_header_offset
    }

    /// Offset in R and capacity of the query-request ring.
    pub fn query_req_data(&self) -> (u64, u64) {
        (self.0.query_req_data_offset, self.0.query_ring_bytes)
    }
}

/// Validator budgets carried in Welcome (design 4.5, 15.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_account_bytes: u32,
    pub max_record_bytes: u32,
    pub max_commit_call_bytes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_account_bytes: 65_536,
            max_record_bytes: 262_144,
            max_commit_call_bytes: 1 << 20,
        }
    }
}

impl Limits {
    /// Checks the budgets against their hard caps (design 4.5) and nothing
    /// else. Zero is a meaningful budget (for example: copy no account
    /// data), and a record budget needs no alignment and no relation to the
    /// ring sizes: what a ring carries is [`effective_max_record`]. The caps
    /// also bound every private scratch buffer sized from these values.
    pub fn validate(&self) -> Result<(), LayoutError> {
        let ok = self.max_account_bytes <= MAX_ACCOUNT_BYTES_CAP
            && self.max_record_bytes <= MAX_RECORD_BYTES_CAP
            && self.max_commit_call_bytes <= MAX_COMMIT_CALL_BYTES_CAP;
        if ok { Ok(()) } else { Err(LayoutError::Limits) }
    }

    /// Largest record a feed ring (or the query-response ring) of
    /// `capacity_bytes` carries under this record budget.
    pub fn ring_max_record(&self, capacity_bytes: u64) -> u32 {
        effective_max_record(self.max_record_bytes, capacity_bytes)
    }
}

/// Kinds and limits of an inject ring of a given capacity.
#[derive(Clone, Copy, Debug)]
pub struct InjectLimits {
    max: u32,
}

impl InjectLimits {
    pub fn for_capacity(capacity_bytes: u64) -> Self {
        Self {
            max: effective_max_record(INJECT_MAX_RECORD_BYTES, capacity_bytes),
        }
    }
}

impl KindLimits for InjectLimits {
    fn max_len(&self, kind: u16) -> Option<u32> {
        matches!(kind, KIND_INJECT_REQUEST | KIND_GATE_DECISION).then_some(self.max)
    }

    fn max_any(&self) -> u32 {
        self.max
    }
}

/// Kinds and limits of a query-request ring of a given capacity.
#[derive(Clone, Copy, Debug)]
pub struct QueryRequestLimits {
    max: u32,
}

impl QueryRequestLimits {
    pub fn for_capacity(capacity_bytes: u64) -> Self {
        Self {
            max: effective_max_record(QUERY_REQ_MAX_RECORD_BYTES, capacity_bytes),
        }
    }
}

impl KindLimits for QueryRequestLimits {
    fn max_len(&self, kind: u16) -> Option<u32> {
        matches!(
            kind,
            KIND_GET_ACCOUNTS | KIND_GET_BANKS | KIND_GET_CHANGED_ACCOUNTS
        )
        .then_some(self.max)
    }

    fn max_any(&self) -> u32 {
        self.max
    }
}

#[cfg(all(test, not(loom)))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    /// No local bound: what the format itself allows.
    const UNBOUNDED: RunnerLayoutLimits = RunnerLayoutLimits {
        max_feed_rings: u32::MAX,
        max_region_bytes: u64::MAX,
    };

    fn config(rings: u32) -> LayoutConfig {
        LayoutConfig {
            feed_ring_count: rings,
            ..LayoutConfig::default()
        }
    }

    /// `rings` feed rings of the smallest capacity: 2 MiB of V each.
    fn tiny(rings: u32) -> LayoutConfig {
        LayoutConfig {
            feed_ring_count: rings,
            feed_ring_bytes: 4096,
            inject_ring_bytes: 4096,
            query_ring_bytes: 4096,
        }
    }

    /// The Welcome of `config` under explicit limits.
    fn within(config: &LayoutConfig, limits: &RunnerLayoutLimits) -> Result<(), LayoutError> {
        let layout = Layout::new(config).unwrap();
        Layout::from_welcome_within(&layout.welcome(), limits)
            .map(|accepted| assert_eq!(accepted, layout))
    }

    /// The limits under explicit values; the limits of the process and the
    /// runner's entry points are tested in `control`.
    #[test]
    fn runner_limits_bound_the_ring_count_and_each_region() {
        let refused = Err(LayoutError::Limits);
        let defaults = RunnerLayoutLimits::default();
        assert_eq!(
            (defaults.max_feed_rings, defaults.max_region_bytes),
            (1024, 16 << 30)
        );
        let bytes = |max_region_bytes: u64| RunnerLayoutLimits {
            max_region_bytes,
            ..defaults
        };

        // The ring count is K itself and the bound is inclusive.
        assert_eq!(within(&tiny(1024), &defaults), Ok(()));
        assert_eq!(within(&tiny(1025), &defaults), refused);

        // So is the byte bound, on V alone: R is half its size.
        let small = Layout::new(&tiny(4)).unwrap();
        assert_eq!((small.v_bytes(), small.r_bytes()), (12 * MIB, 6 * MIB));
        assert_eq!(within(&tiny(4), &bytes(12 * MIB)), Ok(()));
        assert_eq!(within(&tiny(4), &bytes(12 * MIB - 1)), refused);

        // And on R alone: a large inject ring under small feed rings.
        let inbound = LayoutConfig {
            inject_ring_bytes: 64 * MIB,
            ..tiny(4)
        };
        let layout = Layout::new(&inbound).unwrap();
        assert_eq!((layout.v_bytes(), layout.r_bytes()), (12 * MIB, 68 * MIB));
        assert_eq!(within(&inbound, &bytes(68 * MIB)), Ok(()));
        assert_eq!(within(&inbound, &bytes(68 * MIB - 1)), refused);

        // The geometry comes first: limits that admit nothing still report
        // a malformed Welcome as what it is.
        let nothing = RunnerLayoutLimits {
            max_feed_rings: 0,
            max_region_bytes: 0,
        };
        assert_eq!(within(&tiny(4), &nothing), refused);
        let malformed = |edit: fn(&mut WelcomeLayout), error: LayoutError| {
            let mut welcome = small.welcome();
            edit(&mut welcome);
            assert_eq!(Layout::from_welcome_within(&welcome, &nothing), Err(error));
        };
        malformed(|w| w.layout_version = 2, LayoutError::Version);
        // Four rings of 2^61 bytes: no file offset holds that.
        malformed(|w| w.feed_ring_bytes = 1 << 61, LayoutError::TooLarge);
        malformed(|w| w.v_bytes = 0, LayoutError::Mismatch);
        malformed(|w| w.feed_ring_count = 5, LayoutError::Mismatch);
    }

    /// Every area of both regions as `(region, start, end)`.
    fn areas(layout: &Layout) -> Vec<(char, u64, u64)> {
        let w = layout.welcome();
        let rings = layout.feed_ring_count();
        let mut out = vec![('V', 0, CONTROL_BYTES), ('R', 0, CONTROL_BYTES)];
        for ring in 0..=rings {
            let header = layout.ring_header_offset(ring).unwrap();
            out.push(('V', header, header + SLOT_BYTES));
            let tail = layout.ring_tail_offset(ring).unwrap();
            out.push(('R', tail, tail + SLOT_BYTES));
            let (data, bytes) = layout.ring_data(ring).unwrap();
            assert_eq!(data % AREA_ALIGN, 0);
            out.push(('V', data, data + bytes));
        }
        out.push((
            'R',
            w.inject_header_offset,
            w.inject_header_offset + SLOT_BYTES,
        ));
        out.push((
            'R',
            w.query_req_header_offset,
            w.query_req_header_offset + SLOT_BYTES,
        ));
        let (data, bytes) = layout.inject_data();
        assert_eq!(data % AREA_ALIGN, 0);
        out.push(('R', data, data + bytes));
        let (data, bytes) = layout.query_req_data();
        assert_eq!(data % AREA_ALIGN, 0);
        out.push(('R', data, data + bytes));
        out
    }

    fn assert_disjoint_and_in_bounds(layout: &Layout) {
        let all = areas(layout);
        for region in ['V', 'R'] {
            let size = if region == 'V' {
                layout.v_bytes()
            } else {
                layout.r_bytes()
            };
            assert_eq!(size % AREA_ALIGN, 0);
            let mut spans: Vec<(u64, u64)> = all
                .iter()
                .filter(|(r, _, _)| *r == region)
                .map(|(_, start, end)| (*start, *end))
                .collect();
            spans.sort_unstable();
            let mut previous_end = 0;
            for (start, end) in spans {
                assert!(start >= previous_end, "overlap at {start} in {region}");
                assert!(start < end && end <= size);
                assert_eq!(start % 8, 0);
                previous_end = end;
            }
        }
    }

    #[test]
    fn default_layout_matches_the_design() {
        let layout = Layout::new(&LayoutConfig::default()).unwrap();
        let w = layout.welcome();
        assert_eq!(w.layout_version, 1);
        assert_eq!(w.feed_headers_offset, 4096);
        assert_eq!(w.feed_data_offset, 2 * MIB);
        assert_eq!(w.feed_stride, 16 * MIB);
        assert_eq!(w.query_rsp_data_offset, 2 * MIB + 64 * 16 * MIB);
        assert_eq!(w.v_bytes, 2 * MIB + 64 * 16 * MIB + 8 * MIB);
        assert_eq!(w.feed_tails_offset, 4096);
        assert_eq!(w.inject_header_offset, 4096 + 65 * 128);
        assert_eq!(w.query_req_header_offset, 4096 + 66 * 128);
        assert_eq!(w.inject_data_offset, 2 * MIB);
        assert_eq!(w.query_req_data_offset, 4 * MIB);
        assert_eq!(w.r_bytes, 12 * MIB);
        assert_eq!(layout.query_rsp_ring_id(), 64);
        assert_eq!(
            layout.ring_data(64),
            Some((w.query_rsp_data_offset, 8 * MIB))
        );
        assert_eq!(
            layout.ring_data(3),
            Some((2 * MIB + 3 * 16 * MIB, 16 * MIB))
        );
        assert_eq!(layout.ring_data(65), None);
        assert_eq!(layout.ring_header_offset(64), Some(4096 + 64 * 128));
        assert_eq!(layout.ring_header_offset(65), None);
        assert_eq!(layout.ring_tail_offset(65), None);
        assert_disjoint_and_in_bounds(&layout);
        Limits::default().validate().unwrap();
    }

    #[test]
    fn small_and_large_ring_counts() {
        // K = 4 has no pool; small rings still start on 2 MiB boundaries.
        let tiny = Layout::new(&LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 4096,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 16_384,
        })
        .unwrap();
        let w = tiny.welcome();
        assert_eq!(w.feed_stride, 2 * MIB);
        assert_eq!(w.query_rsp_data_offset, 10 * MIB);
        assert_eq!(w.v_bytes, 12 * MIB);
        assert_eq!(w.r_bytes, 6 * MIB);
        assert_disjoint_and_in_bounds(&tiny);

        // Every ring at the smallest physical capacity, inbound included.
        let smallest = Layout::new(&LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 4096,
            inject_ring_bytes: 4096,
            query_ring_bytes: 4096,
        })
        .unwrap();
        assert_eq!(smallest.welcome().r_bytes, 6 * MIB);
        assert_disjoint_and_in_bounds(&smallest);

        // A header table larger than 2 MiB pushes the first data area out.
        let many = Layout::new(&LayoutConfig {
            feed_ring_count: 100_000,
            feed_ring_bytes: 4096,
            inject_ring_bytes: 4096,
            query_ring_bytes: 4096,
        })
        .unwrap();
        let w = many.welcome();
        assert_eq!(w.feed_data_offset, 14 * MIB);
        assert_eq!(w.inject_data_offset, 14 * MIB);
        assert_eq!(w.v_bytes, 14 * MIB + 100_000 * 2 * MIB + 2 * MIB);
        assert_disjoint_and_in_bounds(&many);
        // Consistent as a format, whatever a runner's local limits are.
        assert_eq!(Layout::from_welcome_within(&w, &UNBOUNDED), Ok(many));
        assert_disjoint_and_in_bounds(&Layout::new(&config(64)).unwrap());
        assert_disjoint_and_in_bounds(&Layout::new(&config(5)).unwrap());
    }

    #[test]
    fn invalid_configurations_are_rejected() {
        for rings in [0, 1, 3] {
            assert_eq!(Layout::new(&config(rings)), Err(LayoutError::RingCount));
        }
        // The format has no upper bound on K: this layout is consistent,
        // whether or not any host could map it.
        let widest = Layout::new(&config(u32::MAX)).unwrap();
        assert_eq!(
            Layout::from_welcome_within(&widest.welcome(), &UNBOUNDED),
            Ok(widest)
        );
        let with = |f: fn(&mut LayoutConfig)| {
            let mut c = LayoutConfig::default();
            f(&mut c);
            Layout::new(&c)
        };
        assert_eq!(with(|c| c.feed_ring_bytes = 0), Err(LayoutError::RingBytes));
        assert_eq!(
            with(|c| c.feed_ring_bytes = 2048),
            Err(LayoutError::RingBytes)
        );
        assert_eq!(
            with(|c| c.feed_ring_bytes = 6000),
            Err(LayoutError::RingBytes)
        );
        assert_eq!(
            with(|c| c.feed_ring_bytes = u64::MAX),
            Err(LayoutError::RingBytes)
        );
        assert_eq!(
            with(|c| c.inject_ring_bytes = 2048),
            Err(LayoutError::RingBytes)
        );
        assert_eq!(
            with(|c| c.query_ring_bytes = 12_288),
            Err(LayoutError::RingBytes)
        );
        // A large power of two is a valid capacity.
        assert!(with(|c| c.feed_ring_bytes = 1 << 33).is_ok());
        assert!(with(|c| c.inject_ring_bytes = 4096).is_ok());
        assert!(with(|c| c.query_ring_bytes = 4096).is_ok());
        // Offsets that overflow, and sizes that no file offset can express.
        assert_eq!(
            with(|c| c.feed_ring_bytes = 1 << 63),
            Err(LayoutError::TooLarge)
        );
        assert_eq!(
            with(|c| c.feed_ring_bytes = 1 << 62),
            Err(LayoutError::TooLarge)
        );
        assert_eq!(
            with(|c| {
                c.feed_ring_count = 4;
                c.feed_ring_bytes = 1 << 61;
            }),
            Err(LayoutError::TooLarge)
        );
        assert_eq!(
            with(|c| c.query_ring_bytes = 1 << 63),
            Err(LayoutError::TooLarge)
        );
    }

    #[test]
    fn welcome_round_trips_and_every_corrupt_field_is_rejected() {
        let layout = Layout::new(&LayoutConfig::default()).unwrap();
        let good = layout.welcome();
        assert_eq!(Layout::from_welcome(&good), Ok(layout));

        fn field(w: &mut WelcomeLayout, index: usize) -> &mut u64 {
            match index {
                0 => &mut w.v_bytes,
                1 => &mut w.r_bytes,
                2 => &mut w.feed_ring_bytes,
                3 => &mut w.inject_ring_bytes,
                4 => &mut w.query_ring_bytes,
                5 => &mut w.feed_headers_offset,
                6 => &mut w.feed_data_offset,
                7 => &mut w.feed_stride,
                8 => &mut w.feed_tails_offset,
                9 => &mut w.inject_header_offset,
                10 => &mut w.inject_data_offset,
                11 => &mut w.query_req_header_offset,
                12 => &mut w.query_req_data_offset,
                _ => &mut w.query_rsp_data_offset,
            }
        }
        for index in 0..14 {
            let mut copy = good;
            let original = *field(&mut copy, index);
            for value in [0, 8, original - 8, original + 8, u64::MAX] {
                let mut bad = good;
                *field(&mut bad, index) = value;
                assert!(Layout::from_welcome(&bad).is_err(), "{index} {bad:?}");
            }
        }
        // Offsets and sizes that are aligned but belong to another layout.
        for index in [0, 1, 2, 4, 6, 7, 10, 12, 13] {
            let mut copy = good;
            let original = *field(&mut copy, index);
            for value in [original * 2, original / 2] {
                let mut bad = good;
                *field(&mut bad, index) = value;
                assert!(Layout::from_welcome(&bad).is_err(), "{index} {bad:?}");
            }
        }

        let mut bad = good;
        bad.layout_version = 2;
        assert_eq!(Layout::from_welcome(&bad), Err(LayoutError::Version));
        for rings in [0, 3, 63, 65, u32::MAX] {
            let mut bad = good;
            bad.feed_ring_count = rings;
            assert!(Layout::from_welcome(&bad).is_err());
        }
    }

    #[test]
    fn limits_are_bounded_by_the_hard_caps_only() {
        let check = |f: fn(&mut Limits)| {
            let mut limits = Limits::default();
            f(&mut limits);
            limits.validate()
        };
        assert_eq!(check(|_| {}), Ok(()));
        // Zero and unaligned budgets are meaningful values, not errors.
        assert_eq!(check(|l| l.max_account_bytes = 0), Ok(()));
        assert_eq!(check(|l| l.max_record_bytes = 0), Ok(()));
        assert_eq!(check(|l| l.max_record_bytes = 48), Ok(()));
        assert_eq!(check(|l| l.max_record_bytes = 262_147), Ok(()));
        assert_eq!(check(|l| l.max_commit_call_bytes = 0), Ok(()));
        assert_eq!(check(|l| l.max_account_bytes = 1 << 20), Ok(()));
        assert_eq!(check(|l| l.max_record_bytes = 1 << 20), Ok(()));
        assert_eq!(check(|l| l.max_record_bytes = 2 << 20), Ok(()));
        assert_eq!(check(|l| l.max_record_bytes = 4 << 20), Ok(()));
        assert_eq!(check(|l| l.max_commit_call_bytes = 4 << 20), Ok(()));
        assert_eq!(
            check(|l| l.max_account_bytes = (1 << 20) + 1),
            Err(LayoutError::Limits)
        );
        assert_eq!(
            check(|l| l.max_record_bytes = (4 << 20) + 1),
            Err(LayoutError::Limits)
        );
        assert_eq!(
            check(|l| l.max_record_bytes = u32::MAX),
            Err(LayoutError::Limits)
        );
        assert_eq!(
            check(|l| l.max_commit_call_bytes = (4 << 20) + 1),
            Err(LayoutError::Limits)
        );
    }

    #[test]
    fn effective_record_maximum_is_the_cap_or_a_quarter_ring() {
        // min(cap, capacity / 4), rounded down to 16.
        assert_eq!(effective_max_record(262_144, 16 << 20), 262_144);
        assert_eq!(effective_max_record(2 << 20, 16 << 20), 2 << 20);
        assert_eq!(effective_max_record(4 << 20, 16 << 20), 4 << 20);
        assert_eq!(effective_max_record(4 << 20, 8 << 20), 2 << 20);
        assert_eq!(
            effective_max_record(2 << 20, LayoutConfig::default().query_ring_bytes),
            2 << 20
        );
        assert_eq!(effective_max_record(4 << 20, 4 << 20), 1 << 20);
        assert_eq!(effective_max_record(262_144, 65_536), 16_384);
        assert_eq!(effective_max_record(262_147, 16 << 20), 262_144);
        assert_eq!(effective_max_record(1000, 16 << 20), 992);
        assert_eq!(effective_max_record(8192, 4096), 1024);
        assert_eq!(effective_max_record(4096, 4096), 1024);
        assert_eq!(effective_max_record(u32::MAX, 1 << 63), 0xFFFF_FFF0);
        assert_eq!(effective_max_record(31, 4096), 16);
        // Below one header nothing fits; the endpoint refuses the ring.
        assert_eq!(effective_max_record(15, 4096), 0);
        assert_eq!(effective_max_record(0, 4096), 0);

        let limits = Limits {
            max_record_bytes: 1000,
            ..Limits::default()
        };
        assert_eq!(limits.ring_max_record(4096), 992);
        assert_eq!(limits.ring_max_record(2048), 512);
    }

    #[test]
    fn inbound_kinds_are_closed_sets() {
        let inject = InjectLimits::for_capacity(1 << 20);
        assert_eq!(inject.max_len(1), Some(8192));
        assert_eq!(inject.max_len(2), Some(8192));
        assert_eq!(inject.max_len(0), None);
        assert_eq!(inject.max_len(3), None);
        assert_eq!(inject.max_any(), 8192);
        let query = QueryRequestLimits::for_capacity(LayoutConfig::default().query_ring_bytes);
        assert_eq!(query.max_len(1), Some(4096));
        assert_eq!(query.max_len(2), Some(4096));
        assert_eq!(query.max_len(3), Some(4096));
        assert_eq!(query.max_len(4), None);
        assert_eq!(query.max_len(0), None);
        assert_eq!(query.max_any(), 4096);

        // A small physical ring lowers the limit, it does not invalidate it.
        let inject = InjectLimits::for_capacity(4096);
        assert_eq!(inject.max_len(1), Some(1024));
        assert_eq!(inject.max_any(), 1024);
        let query = QueryRequestLimits::for_capacity(8192);
        assert_eq!(query.max_len(2), Some(2048));
        assert_eq!(query.max_any(), 2048);
    }
}
