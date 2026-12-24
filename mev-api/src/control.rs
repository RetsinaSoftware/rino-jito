//! Frames of the control socket (design 3.3, 5.5, 15.1, 15.2).
//!
//! Every frame, the handshake included, is
//! `{ total_len: u32, kind: u32 }` followed by the payload, little-endian.
//! `total_len` counts the 8 header bytes and is at most 4 MiB.
//!
//! | kind | frame | sender | payload | since |
//! |---|---|---|---|---|
//! | 1 | Hello | runner | 24 bytes, may grow | 1.0 |
//! | 2 | Welcome | validator | 216 bytes, may grow (the two fds travel in `SCM_RIGHTS`) | 1.0 |
//! | 3 | Reject | validator | 8 bytes | 1.0 |
//! | 4 | Subscribe | runner | `generation`, the 24-byte 5.5 header, the counted keys | 1.0 |
//! | 5 | Goodbye | runner | `generation` | 1.0 |
//! | 6 | Detach | validator | 8 bytes | 1.0 |
//! | 7 | ModuleInfo | runner, optional | 144 bytes | 1.1 |
//!
//! Protocol 1.2 adds no frame. It adds the request `GetChangedAccounts`
//! (kind 3) on the query-request ring.
//!
//! Protocol 1.3 adds no frame either. It gives the last four bytes of
//! Welcome, reserved and zero until then, a meaning: the validator's shred
//! version ([`Welcome::shred_version`]).
//!
//! Protocol 1.4 adds no frame either. It appends 8 bytes to Welcome: the
//! dedicated deshred ring id ([`Welcome::deshred_ring_id`], 0 if absent)
//! followed by 4 reserved zero bytes. A 1.3 runner ignores the trailing 8
//! bytes of a 1.4 Welcome; a 1.4 runner accepts a 216-byte 1.3 Welcome and
//! reads `deshred_ring_id = 0`.
//!
//! Protocol 1.5 adds no frame either. It gives the last four bytes of the
//! 224-byte 1.4 Welcome, reserved and zero in 1.4, a meaning: capability
//! flags ([`Welcome::capabilities`]), with bit 0 ([`WELCOME_CAP_INJECT`])
//! set iff the validator has `--mev-inject` enabled. A 1.5 validator writes
//! 0 there to a runner below 1.5; a 1.5 runner reads 0 from a validator
//! below 1.5 and refuses unknown reserved bits.
//!
//! Protocol 1.6 adds no frame either. It assigns bit 1 ([`WELCOME_CAP_GATE`])
//! of [`Welcome::capabilities`] and adds `GateDecision` (`kind = 2`) on the
//! inject ring. A 1.6 validator sets [`WELCOME_CAP_GATE`] only to a runner
//! speaking `>= 1.6` (so a 1.5 runner still sees only [`WELCOME_CAP_INJECT`]
//! and passes its reserved-bit check); a 1.6 runner speaking to a `<= 1.5`
//! validator leaves gate signaling unavailable without touching shared memory.
//!
//! # Versions and growth (design 28.7)
//!
//! The protocol has a major and a minor version, packed like the module
//! ABI's (`major << 16 | minor`, [`crate::abi::mev_version`]). Hello states
//! the runner's, Welcome the validator's. The majors must be equal: the
//! validator answers any other Hello with Reject code 1 and the runner
//! refuses any other Welcome. The session then runs at the **negotiated
//! minor**, the lower of the two ([`negotiated_minor`]).
//!
//! Within a major:
//!
//! 1. **Fields.** Hello and Welcome only grow at their end, by whole
//!    multiples of 8 bytes, up to [`MAX_HELLO_PAYLOAD_BYTES`] and
//!    [`MAX_WELCOME_PAYLOAD_BYTES`]; a field never moves or changes
//!    meaning. Each is sent in the layout of its sender's own minor. A
//!    receiver reads the fields of the lower of the two minors and ignores
//!    the bytes after the layout it knows. From a peer whose stated minor
//!    is not above its own it knows the exact length and refuses any other
//!    ([`Hello::payload_len_of`], [`Welcome::payload_len_of`]). No other
//!    frame grows: each is sent after the versions are known and changes
//!    only with the negotiated minor.
//!
//!    Reserved bytes inside a layout may get a meaning in a later minor,
//!    with zero as "not stated". A sender writes them as zero to a peer
//!    whose stated minor does not have the field, since that peer refuses
//!    reserved bytes that are not zero; a receiver refuses a value there
//!    from a peer whose stated minor does not have it. The validator knows
//!    the runner's minor from its Hello before it writes its Welcome.
//! 2. **Runner to validator.** Every frame kind, and every request kind on
//!    the inject and query-request rings, has a first minor
//!    ([`FrameKind::since_minor`], [`query_kind_since_minor`]). The runner
//!    sends only what the negotiated minor has. The validator accepts
//!    nothing else: a kind the negotiated minor does not have is a
//!    protocol fault, exactly like a kind no version has. An **optional
//!    message** is a frame the runner may leave out and that changes
//!    nothing else in the session when it does; ModuleInfo is the first.
//!    A runner attached to an older validator simply never sends it.
//!    For a ring the rule applies once the ring is served: the validator
//!    checks each request kind of the query-request ring against the
//!    session's minor when it reads it. The inject ring is not served and
//!    has no such check yet.
//! 3. **Validator to runner.** The validator likewise sends only frames
//!    the negotiated minor has. In addition, a kind with
//!    [`OPTIONAL_KIND_BIT`] set is an optional notice: a runner that does
//!    not know it skips its payload (at most
//!    [`MAX_OPTIONAL_PAYLOAD_BYTES`]) and goes on ([`parse_any_header`]).
//!    None is assigned yet. An unknown kind without that bit stays a
//!    protocol fault on both sides.
//! 4. Reject keeps its 8 bytes in every version, so a peer of another
//!    major can still read why it was refused.
//!
//! Welcome also carries the version of the feed the session delivers
//! (design 28.2 item 3), which the runner hands to the module unchanged.
//!
//! # Receiving
//!
//! This module does no I/O. A receiver reads exactly
//! [`FRAME_HEADER_BYTES`], calls [`parse_header`] and only then reads or
//! allocates [`FrameHead::payload_len`] bytes. `parse_header` checks the
//! 4 MiB bound first and then the bounds of the kind, so the length a peer
//! can make the receiver allocate is the fixed size of a fixed frame, the
//! small cap of a frame that may grow, and at most
//! [`MAX_SUBSCRIBE_PAYLOAD_BYTES`] (about 2 MiB) for Subscribe.
//! [`Frame::parse_payload`] then decodes the payload, which must be exactly
//! that long.
//!
//! As everywhere in [`crate::wire`], no struct is cast over bytes, reserved
//! bytes must be zero and are written as zero, and code or flag values the
//! design does not assign are returned raw rather than rejected.

use crate::{
    abi::{mev_version, version_major, version_minor},
    layout::{
        API_VERSION, KIND_GATE_DECISION, KIND_GET_ACCOUNTS, KIND_GET_BANKS,
        KIND_GET_CHANGED_ACCOUNTS, KIND_INJECT_REQUEST, Layout, LayoutError, Limits, MAGIC,
        WelcomeLayout,
    },
    wire::{
        Framing, MAX_SUBSCRIBE_ACCOUNTS, MAX_SUBSCRIBE_OWNER_PROGRAMS, Pad, Reader,
        SubscribeHeader, SubscribeView, WireError, Writer, encode_subscribe,
    },
};

/// Major of the control protocol this build speaks.
pub const PROTOCOL_MAJOR: u16 = 1;
/// Minor of the control protocol this build speaks. 1.0 is the six frames
/// of design 15.1 under the growth rules of the module docs; 1.1 adds
/// ModuleInfo; 1.2 adds the request `GetChangedAccounts` on the
/// query-request ring; 1.3 adds the shred version to Welcome; 1.4 appends
/// the dedicated deshred ring id to Welcome; 1.5 assigns capability flags in
/// the trailing 4 bytes of Welcome; 1.6 adds [`WELCOME_CAP_GATE`] and
/// `GateDecision` (`kind = 2`) on the inject ring.
pub const PROTOCOL_MINOR: u16 = 6;
/// What this build puts in its Hello or Welcome.
pub const PROTOCOL_VERSION: u32 = mev_version(PROTOCOL_MAJOR, PROTOCOL_MINOR);
/// The first minor with [`FrameKind::ModuleInfo`].
pub const MINOR_MODULE_INFO: u16 = 1;
/// The first minor with `GetChangedAccounts`.
pub const MINOR_GET_CHANGED_ACCOUNTS: u16 = 2;
/// The first minor whose Welcome states the shred version.
pub const MINOR_SHRED_VERSION: u16 = 3;
/// The first minor whose Welcome appends the dedicated deshred ring id.
pub const MINOR_DESHRED_RING: u16 = 4;
/// The first minor whose Welcome states capability flags at offset 220.
pub const MINOR_CAPABILITIES: u16 = 5;
/// The first minor whose Welcome can advertise [`WELCOME_CAP_GATE`] and whose
/// inject ring accepts `GateDecision` (`kind = 2`).
pub const MINOR_GATE: u16 = 6;
/// `Welcome::capabilities` bit 0: the validator has `--mev-inject` enabled.
pub const WELCOME_CAP_INJECT: u32 = 1 << 0;
/// `Welcome::capabilities` bit 1 (protocol >= 1.6): the validator supports
/// bounded market-gate signaling (`GateDecision` on the inject ring).
pub const WELCOME_CAP_GATE: u32 = 1 << 1;
/// Mask of all `Welcome::capabilities` bits assigned in protocol 1.6. Bits
/// `2..31` are reserved and must be 0.
pub const WELCOME_CAP_KNOWN: u32 = WELCOME_CAP_INJECT | WELCOME_CAP_GATE;
/// Payload length of a Welcome in protocol 1.0 to 1.3 (before 1.4 appended
/// `deshred_ring_id` and its 4-byte padding).
pub const WELCOME_V1_0_BYTES: usize = 216;

// The word at `V_API_VERSION` is the protocol major: it changes only with
// an incompatible protocol, which a runner is refused for at its Hello.
const _: () = assert!(API_VERSION == PROTOCOL_MAJOR as u32);

/// The minor a session between a peer that stated `peer_version` and this
/// build runs at: the lower of the two minors. `None` if the majors differ
/// (no session).
pub const fn negotiated_minor(peer_version: u32) -> Option<u16> {
    if version_major(peer_version) != PROTOCOL_MAJOR {
        return None;
    }
    let peer = version_minor(peer_version);
    Some(if peer < PROTOCOL_MINOR {
        peer
    } else {
        PROTOCOL_MINOR
    })
}

/// The first minor of protocol major 1 whose validator serves `kind` on
/// the query-request ring; `None` for a kind no minor has. The validator
/// treats a kind the negotiated minor does not have as a protocol fault.
pub const fn query_kind_since_minor(kind: u16) -> Option<u16> {
    match kind {
        KIND_GET_ACCOUNTS | KIND_GET_BANKS => Some(0),
        KIND_GET_CHANGED_ACCOUNTS => Some(MINOR_GET_CHANGED_ACCOUNTS),
        _ => None,
    }
}

/// The first minor of protocol major 1 whose validator accepts `kind` on the
/// inject ring; `None` for a kind no minor has.
pub const fn inject_kind_since_minor(kind: u16) -> Option<u16> {
    match kind {
        KIND_INJECT_REQUEST => Some(0),
        KIND_GATE_DECISION => Some(MINOR_GATE),
        _ => None,
    }
}

/// Mask of `Welcome::capabilities` bits assigned by protocol `1.minor`.
const fn welcome_cap_mask_for_minor(minor: u16) -> u32 {
    if minor < MINOR_CAPABILITIES {
        0
    } else if minor < MINOR_GATE {
        WELCOME_CAP_INJECT
    } else {
        WELCOME_CAP_KNOWN
    }
}

/// Size of `{ total_len, kind }`.
pub const FRAME_HEADER_BYTES: usize = 8;
/// Largest `total_len`, header included.
pub const MAX_FRAME_BYTES: u32 = 4 << 20;
/// Largest Hello payload of protocol major 1, whatever its minor.
pub const MAX_HELLO_PAYLOAD_BYTES: usize = 256;
/// Largest Welcome payload of protocol major 1, whatever its minor.
pub const MAX_WELCOME_PAYLOAD_BYTES: usize = 1024;
/// A frame kind with this bit is an optional notice from the validator: a
/// runner that does not know the kind skips the frame.
pub const OPTIONAL_KIND_BIT: u32 = 1 << 31;
/// Largest payload of an optional notice.
pub const MAX_OPTIONAL_PAYLOAD_BYTES: usize = 4096;

/// `generation` plus the 5.5 header: a Subscribe payload without keys.
const SUBSCRIBE_FIXED_BYTES: usize = 32;
/// Largest Subscribe payload: `generation`, the header, 256 owner programs
/// and 65,536 accounts.
pub const MAX_SUBSCRIBE_PAYLOAD_BYTES: usize = 2_105_376;

#[allow(clippy::arithmetic_side_effects)]
const _: () = {
    assert!(SUBSCRIBE_FIXED_BYTES == 8 + SubscribeHeader::SIZE);
    assert!(
        MAX_SUBSCRIBE_PAYLOAD_BYTES
            == SUBSCRIBE_FIXED_BYTES
                + 32 * (MAX_SUBSCRIBE_OWNER_PROGRAMS as usize + MAX_SUBSCRIBE_ACCOUNTS as usize)
    );
    assert!(MAX_SUBSCRIBE_PAYLOAD_BYTES + FRAME_HEADER_BYTES <= MAX_FRAME_BYTES as usize);
};

/// Why bytes are not a control frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// `total_len` is above 4 MiB. Checked before anything else.
    Oversize,
    /// `kind` is not a frame kind this build knows.
    UnknownKind,
    /// `total_len` is below the header size or is not a length a frame of
    /// this kind can have.
    Length,
    /// Fewer bytes than the header announced.
    Truncated,
    /// More bytes than the header announced.
    TrailingBytes,
    /// The payload has the announced length but is not a valid encoding.
    Body(WireError),
}

impl From<WireError> for ControlError {
    fn from(error: WireError) -> Self {
        Self::Body(error)
    }
}

wire_enum! {
    /// Frame kinds (design 15.1).
    pub enum FrameKind: u32 {
        Hello = 1,
        Welcome = 2,
        Reject = 3,
        Subscribe = 4,
        Goodbye = 5,
        Detach = 6,
        ModuleInfo = 7,
    }
}

/// Which side of the socket sends a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    Runner,
    Validator,
}

impl FrameKind {
    /// The side that sends this kind. A frame arriving from the other side
    /// is a protocol fault.
    pub fn sender(self) -> Peer {
        match self {
            Self::Hello | Self::Subscribe | Self::Goodbye | Self::ModuleInfo => Peer::Runner,
            Self::Welcome | Self::Reject | Self::Detach => Peer::Validator,
        }
    }

    /// Smallest and largest payload of this kind, in bytes. Between the
    /// two a payload grows in steps of [`Self::payload_step`].
    pub fn payload_bounds(self) -> (usize, usize) {
        match self {
            Self::Hello => (Hello::SIZE, MAX_HELLO_PAYLOAD_BYTES),
            Self::Welcome => (WELCOME_V1_0_BYTES, MAX_WELCOME_PAYLOAD_BYTES),
            Self::Reject => (Reject::SIZE, Reject::SIZE),
            Self::Subscribe => (SUBSCRIBE_FIXED_BYTES, MAX_SUBSCRIBE_PAYLOAD_BYTES),
            Self::Goodbye => (Goodbye::SIZE, Goodbye::SIZE),
            Self::Detach => (Detach::SIZE, Detach::SIZE),
            Self::ModuleInfo => (ModuleInfo::SIZE, ModuleInfo::SIZE),
        }
    }

    /// The unit a payload of this kind grows by above its smallest size:
    /// a 32-byte key for Subscribe, 8 bytes for a frame later minors may
    /// append fields to.
    pub fn payload_step(self) -> usize {
        match self {
            Self::Subscribe => 32,
            _ => 8,
        }
    }

    /// The first minor of protocol major 1 that has this kind. A session
    /// whose negotiated minor is lower never carries it.
    pub fn since_minor(self) -> u16 {
        match self {
            Self::ModuleInfo => MINOR_MODULE_INFO,
            _ => 0,
        }
    }
}

wire_struct! {
    /// The eight bytes in front of every payload.
    pub struct FrameHeader [8] {
        /// Whole frame, these eight bytes included.
        0 => total_len: u32,
        4 => kind: u32,
    }
}

/// A frame header that passed [`parse_header`]: a known kind and a payload
/// length that kind can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHead {
    kind: FrameKind,
    payload_len: usize,
}

impl FrameHead {
    pub fn kind(&self) -> FrameKind {
        self.kind
    }

    /// Bytes that follow the header. Bounded by
    /// [`FrameKind::payload_bounds`] of the kind.
    pub fn payload_len(&self) -> usize {
        self.payload_len
    }
}

/// The raw kind and the payload length of a header within the 4 MiB bound.
fn split_header(bytes: &[u8; FRAME_HEADER_BYTES]) -> Result<(u32, usize), ControlError> {
    let header = FrameHeader::read(&mut Reader::new(bytes))?;
    if header.total_len > MAX_FRAME_BYTES {
        return Err(ControlError::Oversize);
    }
    let total = usize::try_from(header.total_len).map_err(|_| ControlError::Oversize)?;
    let payload_len = total
        .checked_sub(FRAME_HEADER_BYTES)
        .ok_or(ControlError::Length)?;
    Ok((header.kind, payload_len))
}

/// The lengths `kind` allows: within its bounds and a whole number of its
/// steps above the smallest.
fn known_head(kind: FrameKind, payload_len: usize) -> Result<FrameHead, ControlError> {
    let (min, max) = kind.payload_bounds();
    let variable = payload_len.checked_sub(min).ok_or(ControlError::Length)?;
    if payload_len > max || variable.checked_rem(kind.payload_step()) != Some(0) {
        return Err(ControlError::Length);
    }
    Ok(FrameHead { kind, payload_len })
}

/// Validates the header of a frame before its payload is read: the 4 MiB
/// bound, then the kind, then the lengths that kind allows (a Subscribe
/// payload is 32 bytes plus a whole number of 32-byte keys; a Hello or a
/// Welcome is its layout plus a whole number of 8-byte steps up to its
/// cap). Every kind this build does not know is refused, whatever its
/// bits: this is the validator's reading, and the runner's during the
/// handshake.
pub fn parse_header(bytes: &[u8; FRAME_HEADER_BYTES]) -> Result<FrameHead, ControlError> {
    let (kind, payload_len) = split_header(bytes)?;
    let kind = FrameKind::from_wire(kind).ok_or(ControlError::UnknownKind)?;
    known_head(kind, payload_len)
}

/// A header as a runner reads it once its session is live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnyHead {
    /// A kind this build knows; see [`parse_header`].
    Known(FrameHead),
    /// An optional notice of a kind this build does not know
    /// ([`OPTIONAL_KIND_BIT`]): `payload_len` bytes follow, at most
    /// [`MAX_OPTIONAL_PAYLOAD_BYTES`], to be skipped without a look.
    Skip { kind: u32, payload_len: usize },
}

/// [`parse_header`] for the runner's side of a live session: a kind this
/// build does not know is skipped if it carries [`OPTIONAL_KIND_BIT`] and
/// its payload is within [`MAX_OPTIONAL_PAYLOAD_BYTES`], and is refused as
/// before otherwise. The validator never reads a header this way.
pub fn parse_any_header(bytes: &[u8; FRAME_HEADER_BYTES]) -> Result<AnyHead, ControlError> {
    let (raw, payload_len) = split_header(bytes)?;
    match FrameKind::from_wire(raw) {
        Some(kind) => known_head(kind, payload_len).map(AnyHead::Known),
        None if raw & OPTIONAL_KIND_BIT == 0 => Err(ControlError::UnknownKind),
        None if payload_len > MAX_OPTIONAL_PAYLOAD_BYTES => Err(ControlError::Length),
        None => Ok(AnyHead::Skip {
            kind: raw,
            payload_len,
        }),
    }
}

/// Checks the length of a Hello or Welcome payload against the minor its
/// sender stated (rule 1 of the module docs). `known` is the exact length
/// of the layout of a minor this build knows, `own` this build's layout.
fn check_growth(
    payload_len: usize,
    stated: u32,
    known: usize,
    own: usize,
) -> Result<(), WireError> {
    if version_major(stated) != PROTOCOL_MAJOR {
        // Another major: nothing is known about what follows the fields
        // every major keeps. The version check refuses the peer.
        return Ok(());
    }
    if version_minor(stated) <= PROTOCOL_MINOR {
        match payload_len.cmp(&known) {
            core::cmp::Ordering::Less => Err(WireError::Truncated),
            core::cmp::Ordering::Equal => Ok(()),
            core::cmp::Ordering::Greater => Err(WireError::TrailingBytes),
        }
    } else if payload_len < own {
        // A later minor only appends.
        Err(WireError::Truncated)
    } else {
        Ok(())
    }
}

wire_struct! {
    /// First frame of a connection, runner to validator: the layout of
    /// protocol 1.0 and 1.1. A later minor appends its fields after these
    /// (module docs, rule 1).
    pub struct Hello [24] {
        /// [`MAGIC`].
        0 => magic: u64,
        /// The runner's protocol version, `major << 16 | minor`
        /// ([`PROTOCOL_VERSION`] of its build).
        8 => protocol_version: u32,
        /// No bit is assigned; unknown bits are ignored.
        12 => flags: u32,
        16 => pid: u32,
        20 => _pad: Pad<4>,
    }
}

/// Why a well-formed Hello is refused (Reject code 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloError {
    Magic,
    /// The runner's protocol major is not [`PROTOCOL_MAJOR`].
    Major,
}

impl Hello {
    /// The Hello of this build for the process `pid`.
    pub fn new(pid: u32) -> Self {
        Self {
            magic: MAGIC,
            protocol_version: PROTOCOL_VERSION,
            flags: 0,
            pid,
            _pad: Pad::ZERO,
        }
    }

    /// The exact payload length of a Hello of protocol `1.minor`, for
    /// every minor this build knows; `None` for a later one.
    pub const fn payload_len_of(minor: u16) -> Option<usize> {
        if minor <= PROTOCOL_MINOR {
            Some(Self::SIZE)
        } else {
            None
        }
    }

    /// Parses a Hello payload: the fields of this layout, then whatever a
    /// later minor appended, which is not looked at. A payload from a
    /// runner whose stated minor this build knows must have exactly that
    /// minor's length.
    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let value = Self::read(&mut Reader::new(bytes))?;
        let known = Self::payload_len_of(version_minor(value.protocol_version));
        check_growth(
            bytes.len(),
            value.protocol_version,
            known.unwrap_or(Self::SIZE),
            Self::SIZE,
        )?;
        Ok(value)
    }

    /// Encodes the exact payload into `out` and returns its length.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut w = Writer::new(out);
        self.write(&mut w)?;
        Ok(w.finish())
    }

    /// Checks the magic and the protocol major, and returns the minor the
    /// session runs at: the lower of the runner's and this build's.
    pub fn check(&self) -> Result<u16, HelloError> {
        if self.magic != MAGIC {
            return Err(HelloError::Magic);
        }
        negotiated_minor(self.protocol_version).ok_or(HelloError::Major)
    }
}

wire_struct! {
    /// Reply to an accepted Hello (design 15.2): 216 bytes in protocol 1.0 to
    /// 1.3, 224 bytes from protocol 1.4 (appending `deshred_ring_id`, plus
    /// `capabilities` from protocol 1.5 in the 4 bytes reserved in 1.4). A
    /// later minor appends its fields after these (module docs, rule 1). V and
    /// R arrive with it in `SCM_RIGHTS`. It carries no cursors: every ring is
    /// cut over to the new generation by its own producer.
    pub struct Welcome [224] {
        /// Never 0: generation 0 means inactive.
        0 => generation: u64,
        8 => layout_version: u32,
        /// K. V holds K + 1 rings; ring id K is the query-response ring.
        12 => feed_ring_count: u32,
        16 => v_bytes: u64,
        24 => r_bytes: u64,
        32 => feed_ring_bytes: u64,
        40 => inject_ring_bytes: u64,
        48 => query_ring_bytes: u64,
        56 => feed_headers_offset: u64,
        64 => feed_data_offset: u64,
        72 => feed_stride: u64,
        80 => feed_tails_offset: u64,
        88 => inject_header_offset: u64,
        96 => inject_data_offset: u64,
        104 => query_req_header_offset: u64,
        112 => query_req_data_offset: u64,
        120 => query_rsp_data_offset: u64,
        128 => identity: [u8; 32],
        /// NUL-padded text: up to 32 bytes without a NUL, then only NUL
        /// bytes. The bytes before the padding are not interpreted here.
        /// [`Welcome::parse`], [`Welcome::encode`] and
        /// [`Welcome::encode_frame`] refuse any other content, so a value
        /// set by hand is checked before it reaches the wire.
        160 => validator_version: [u8; 32],
        192 => max_account_bytes: u32,
        196 => max_record_bytes: u32,
        200 => max_commit_call_bytes: u32,
        /// The validator's protocol version, `major << 16 | minor`.
        204 => protocol_version: u32,
        /// The version of the feed this session delivers, `major << 16 |
        /// minor` (design 28.2 item 3).
        208 => feed_version: u32,
        /// The validator's shred version, from protocol 1.3
        /// ([`MINOR_SHRED_VERSION`]); 0 if it is not stated. These four
        /// bytes were reserved and zero before 1.3, so a validator of an
        /// earlier minor states 0, and a validator of 1.3 writes 0 to a
        /// runner of an earlier minor ([`Welcome::with_shred_version`]).
        /// A shred version is a 16-bit number today and never 0 on a
        /// running cluster.
        212 => shred_version: u32,
        /// Dedicated SPSC deshred feed ring id (`>= FIRST_POOL_RING`, `< K`),
        /// from protocol 1.4 ([`MINOR_DESHRED_RING`]); 0 when the validator is
        /// below 1.4 or no dedicated deshred ring is reserved.
        216 => deshred_ring_id: u32,
        /// Validator capability flags, from protocol 1.5
        /// ([`MINOR_CAPABILITIES`]); 0 below 1.5 (where these four bytes were
        /// reserved padding in 1.4). Bit 0 is [`WELCOME_CAP_INJECT`]; bit 1
        /// (protocol >= 1.6) is [`WELCOME_CAP_GATE`]; bits `2..31` are
        /// reserved and must be 0.
        220 => capabilities: u32,
    }
}

/// The text of a NUL-padded field: the bytes before the first NUL (all 32
/// if there is none). `None` if a byte after the first NUL is not NUL.
fn nul_padded_text(raw: &[u8; 32]) -> Option<&[u8]> {
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    let (text, padding) = raw.split_at_checked(end)?;
    padding.iter().all(|byte| *byte == 0).then_some(text)
}

/// Why a Welcome cannot be built or is refused by the runner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WelcomeError {
    /// `generation` is 0.
    Generation,
    /// The layout or the limits are invalid, or the layout is above the
    /// runner's local limits; see [`LayoutError`].
    Layout(LayoutError),
    /// The version text is not NUL-padded: a non-NUL byte follows a NUL.
    /// When building, also: the text is longer than 32 bytes or contains a
    /// NUL.
    VersionText,
    /// The validator's protocol major is not [`PROTOCOL_MAJOR`].
    ProtocolMajor,
    /// The feed's major is not the one this build delivers
    /// ([`crate::abi::FEED_VERSION`]).
    FeedMajor,
    /// `capabilities` sets reserved unknown bits, or is non-zero in a
    /// Welcome whose protocol minor is below [`MINOR_CAPABILITIES`].
    Capabilities,
}

impl From<LayoutError> for WelcomeError {
    fn from(error: LayoutError) -> Self {
        Self::Layout(error)
    }
}

impl Welcome {
    /// The Welcome of this build for a session of `generation` over
    /// `layout`: its own protocol version and the feed it writes
    /// ([`crate::abi::FEED_VERSION`]).
    pub fn new(
        generation: u64,
        layout: &Layout,
        identity: [u8; 32],
        validator_version: &str,
        limits: &Limits,
    ) -> Result<Self, WelcomeError> {
        if generation == 0 {
            return Err(WelcomeError::Generation);
        }
        limits.validate()?;
        let text = validator_version.as_bytes();
        let mut version = [0u8; 32];
        if text.contains(&0) {
            return Err(WelcomeError::VersionText);
        }
        version
            .get_mut(..text.len())
            .ok_or(WelcomeError::VersionText)?
            .copy_from_slice(text);
        let w = layout.welcome();
        Ok(Self {
            generation,
            layout_version: w.layout_version,
            feed_ring_count: w.feed_ring_count,
            v_bytes: w.v_bytes,
            r_bytes: w.r_bytes,
            feed_ring_bytes: w.feed_ring_bytes,
            inject_ring_bytes: w.inject_ring_bytes,
            query_ring_bytes: w.query_ring_bytes,
            feed_headers_offset: w.feed_headers_offset,
            feed_data_offset: w.feed_data_offset,
            feed_stride: w.feed_stride,
            feed_tails_offset: w.feed_tails_offset,
            inject_header_offset: w.inject_header_offset,
            inject_data_offset: w.inject_data_offset,
            query_req_header_offset: w.query_req_header_offset,
            query_req_data_offset: w.query_req_data_offset,
            query_rsp_data_offset: w.query_rsp_data_offset,
            identity,
            validator_version: version,
            max_account_bytes: limits.max_account_bytes,
            max_record_bytes: limits.max_record_bytes,
            max_commit_call_bytes: limits.max_commit_call_bytes,
            protocol_version: PROTOCOL_VERSION,
            feed_version: crate::abi::FEED_VERSION,
            shred_version: 0,
            deshred_ring_id: 0,
            capabilities: 0,
        })
    }

    /// This Welcome with the validator's shred version, for a session
    /// that runs at `session_minor` (the minor negotiated with the
    /// runner's Hello). Below [`MINOR_SHRED_VERSION`] the field stays 0:
    /// such a runner knows these bytes as reserved and refuses a Welcome
    /// in which they are not zero.
    #[must_use]
    pub fn with_shred_version(mut self, shred_version: u32, session_minor: u16) -> Self {
        self.shred_version = if session_minor >= MINOR_SHRED_VERSION {
            shred_version
        } else {
            0
        };
        self
    }

    /// This Welcome with the validator's dedicated deshred ring id, for a
    /// session running at `session_minor`. Below [`MINOR_DESHRED_RING`] the
    /// field stays 0.
    #[must_use]
    pub fn with_deshred_ring_id(mut self, deshred_ring_id: u32, session_minor: u16) -> Self {
        self.deshred_ring_id = if session_minor >= MINOR_DESHRED_RING {
            deshred_ring_id
        } else {
            0
        };
        self
    }

    /// This Welcome with the validator's capability flags, for a session
    /// running at `session_minor`. Below [`MINOR_CAPABILITIES`] the field
    /// stays 0 so a 1.4 runner's zero-padding check passes.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: u32, session_minor: u16) -> Self {
        self.capabilities = if session_minor >= MINOR_CAPABILITIES {
            capabilities
        } else {
            0
        };
        self
    }

    /// This Welcome with [`WELCOME_CAP_INJECT`] set iff `inject_enabled` and
    /// `session_minor >= MINOR_CAPABILITIES`.
    #[must_use]
    pub fn with_inject_enabled(self, inject_enabled: bool, session_minor: u16) -> Self {
        let caps = if inject_enabled {
            self.capabilities | WELCOME_CAP_INJECT
        } else {
            self.capabilities & !WELCOME_CAP_INJECT
        };
        self.with_capabilities(caps, session_minor)
    }

    /// This Welcome with [`WELCOME_CAP_GATE`] set iff `gate_enabled` and
    /// `session_minor >= MINOR_GATE`.
    #[must_use]
    pub fn with_gate_enabled(self, gate_enabled: bool, session_minor: u16) -> Self {
        let caps = if gate_enabled && session_minor >= MINOR_GATE {
            self.capabilities | WELCOME_CAP_GATE
        } else {
            self.capabilities & !WELCOME_CAP_GATE
        };
        self.with_capabilities(caps, session_minor)
    }

    /// Whether [`WELCOME_CAP_INJECT`] is advertised in [`Self::capabilities`].
    pub const fn inject_enabled(&self) -> bool {
        self.capabilities & WELCOME_CAP_INJECT != 0
    }

    /// Whether [`WELCOME_CAP_GATE`] is advertised in [`Self::capabilities`].
    pub const fn gate_enabled(&self) -> bool {
        self.capabilities & WELCOME_CAP_GATE != 0
    }

    /// The exact payload length of a Welcome of protocol `1.minor`, for
    /// every minor this build knows; `None` for a later one.
    pub const fn payload_len_of(minor: u16) -> Option<usize> {
        match minor {
            0..=3 => Some(WELCOME_V1_0_BYTES),
            MINOR_DESHRED_RING..=MINOR_GATE => Some(Self::SIZE),
            _ => None,
        }
    }

    /// The minor the session runs at: the lower of the validator's and
    /// this build's. `None` if the majors differ.
    pub fn negotiated_minor(&self) -> Option<u16> {
        negotiated_minor(self.protocol_version)
    }

    /// The layout fields, as the peer stated them. Not validated.
    pub fn layout(&self) -> WelcomeLayout {
        WelcomeLayout {
            layout_version: self.layout_version,
            feed_ring_count: self.feed_ring_count,
            v_bytes: self.v_bytes,
            r_bytes: self.r_bytes,
            feed_ring_bytes: self.feed_ring_bytes,
            inject_ring_bytes: self.inject_ring_bytes,
            query_ring_bytes: self.query_ring_bytes,
            feed_headers_offset: self.feed_headers_offset,
            feed_data_offset: self.feed_data_offset,
            feed_stride: self.feed_stride,
            feed_tails_offset: self.feed_tails_offset,
            inject_header_offset: self.inject_header_offset,
            inject_data_offset: self.inject_data_offset,
            query_req_header_offset: self.query_req_header_offset,
            query_req_data_offset: self.query_req_data_offset,
            query_rsp_data_offset: self.query_rsp_data_offset,
        }
    }

    /// The budgets, as the peer stated them. Not validated.
    pub fn limits(&self) -> Limits {
        Limits {
            max_account_bytes: self.max_account_bytes,
            max_record_bytes: self.max_record_bytes,
            max_commit_call_bytes: self.max_commit_call_bytes,
        }
    }

    /// Length of the whole frame, header included.
    pub const FRAME_BYTES: usize = FRAME_HEADER_BYTES.saturating_add(Self::SIZE);

    /// The version text as raw bytes, without its NUL padding. `None` if
    /// the field is not NUL-padded (a non-NUL byte follows a NUL); a value
    /// that came out of [`Welcome::parse`] always has it.
    pub fn validator_version_bytes(&self) -> Option<&[u8]> {
        nul_padded_text(&self.validator_version)
    }

    /// The version text as a string. `None` if the field is not NUL-padded
    /// or the text is not UTF-8; no character set is required on the wire.
    pub fn validator_version(&self) -> Option<&str> {
        core::str::from_utf8(self.validator_version_bytes()?).ok()
    }

    /// Whether `protocol_version` carries the 1.4 trailing deshred ring field.
    fn has_deshred_ring_field(&self) -> bool {
        version_major(self.protocol_version) == PROTOCOL_MAJOR
            && version_minor(self.protocol_version) >= MINOR_DESHRED_RING
    }

    /// Payload byte length written for `self.protocol_version`.
    fn encoded_len(&self) -> usize {
        if self.has_deshred_ring_field() {
            Self::SIZE
        } else {
            WELCOME_V1_0_BYTES
        }
    }

    /// The reserved bytes of the version field are padding like any other,
    /// and so are the bytes of the shred version or deshred ring id in a
    /// Welcome whose protocol minor does not have them.
    fn check_padding(&self) -> Result<(), WireError> {
        if self.validator_version_bytes().is_none() {
            return Err(WireError::NonZeroPadding);
        }
        if self.shred_version != 0
            && version_major(self.protocol_version) == PROTOCOL_MAJOR
            && version_minor(self.protocol_version) < MINOR_SHRED_VERSION
        {
            return Err(WireError::NonZeroPadding);
        }
        if self.deshred_ring_id != 0
            && version_major(self.protocol_version) == PROTOCOL_MAJOR
            && version_minor(self.protocol_version) < MINOR_DESHRED_RING
        {
            return Err(WireError::NonZeroPadding);
        }
        if version_major(self.protocol_version) == PROTOCOL_MAJOR {
            let allowed = welcome_cap_mask_for_minor(version_minor(self.protocol_version));
            if self.capabilities & !allowed != 0 {
                return Err(WireError::NonZeroPadding);
            }
        } else if self.capabilities & !WELCOME_CAP_KNOWN != 0 {
            return Err(WireError::NonZeroPadding);
        }
        Ok(())
    }

    /// Parses a Welcome payload: the fields of the lower of the peer's minor
    /// and this build's, then whatever a later minor appended, which is not
    /// looked at. A payload from a validator whose stated minor this build
    /// knows must have exactly that minor's length (216 bytes for 1.0..=1.3,
    /// 224 bytes for 1.4). A version field with a non-NUL byte after a NUL is
    /// rejected as [`WireError::NonZeroPadding`].
    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let Some(prefix) = bytes.get(..WELCOME_V1_0_BYTES) else {
            return Err(WireError::Truncated);
        };
        let Some(version_bytes) = prefix.get(204..208) else {
            return Err(WireError::Truncated);
        };
        let stated = u32::from_le_bytes(
            <[u8; 4]>::try_from(version_bytes).map_err(|_| WireError::Truncated)?,
        );
        let known = Self::payload_len_of(version_minor(stated));
        check_growth(bytes.len(), stated, known.unwrap_or(Self::SIZE), Self::SIZE)?;
        let value = if version_major(stated) == PROTOCOL_MAJOR
            && version_minor(stated) >= MINOR_DESHRED_RING
        {
            Self::read(&mut Reader::new(bytes))?
        } else {
            let mut padded = [0u8; Self::SIZE];
            let Some(head) = padded.get_mut(..WELCOME_V1_0_BYTES) else {
                return Err(WireError::Truncated);
            };
            head.copy_from_slice(prefix);
            Self::read(&mut Reader::new(&padded))?
        };
        value.check_padding()?;
        Ok(value)
    }

    /// Encodes the exact payload into `out` and returns its length. A
    /// version field that is not NUL-padded is refused with
    /// [`WireError::NonZeroPadding`] and nothing is written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        self.check_padding()?;
        let mut full = [0u8; Self::SIZE];
        let mut scratch = Writer::new(&mut full);
        self.write(&mut scratch)?;
        let len = self.encoded_len();
        let src = full.get(..len).ok_or(WireError::NoSpace)?;
        let mut w = Writer::new(out);
        w.bytes(src)?;
        Ok(w.finish())
    }

    /// Encodes the frame, header included, into `out`. Returns its length.
    /// Refuses a version field that is not NUL-padded, like
    /// [`Welcome::encode`].
    pub fn encode_frame(&self, out: &mut [u8]) -> Result<usize, WireError> {
        self.check_padding()?;
        let mut full = [0u8; Self::SIZE];
        let mut scratch = Writer::new(&mut full);
        self.write(&mut scratch)?;
        let len = self.encoded_len();
        let src = full.get(..len).ok_or(WireError::NoSpace)?;
        let mut w = Writer::new(out);
        write_header(&mut w, FrameKind::Welcome, len)?;
        w.bytes(src)?;
        Ok(w.finish())
    }

    /// What the runner checks before it maps anything: the protocol major
    /// and the feed major, a non-zero
    /// generation, the layout version, the capacities, every offset and
    /// both sizes recomputed from the capacities (any difference is
    /// rejected), the ring count and both region sizes against the limits
    /// of this runner process
    /// ([`crate::layout::RunnerLayoutLimits`]: 1024 feed rings and 16 GiB
    /// per region unless the runner installed others at startup), the
    /// budgets against their hard caps, and that the version text is
    /// NUL-padded. Constant time; nothing is allocated, whatever the ring
    /// count says.
    ///
    /// Capacities are the peer's choice within those limits: any set of
    /// valid capacities with the offsets and sizes that follow from them is
    /// accepted, also where two capacities happen to give the same offsets.
    /// A consistent Welcome above the local limits is
    /// `WelcomeError::Layout(LayoutError::Limits)`.
    ///
    /// The sizes are then checked against the real files (`fstat`) and the
    /// seals by [`crate::shm::RunnerRegions::attach`], which takes
    /// [`Welcome::layout`], [`Welcome::limits`] and the generation and
    /// repeats these checks.
    pub fn validate(&self) -> Result<Layout, WelcomeError> {
        if self.negotiated_minor().is_none() {
            return Err(WelcomeError::ProtocolMajor);
        }
        let allowed_caps = welcome_cap_mask_for_minor(version_minor(self.protocol_version));
        if self.capabilities & !allowed_caps != 0 {
            return Err(WelcomeError::Capabilities);
        }
        if version_major(self.feed_version) != version_major(crate::abi::FEED_VERSION) {
            return Err(WelcomeError::FeedMajor);
        }
        if self.generation == 0 {
            return Err(WelcomeError::Generation);
        }
        let layout = Layout::from_welcome(&self.layout())?;
        self.limits().validate()?;
        if self.validator_version_bytes().is_none() {
            return Err(WelcomeError::VersionText);
        }
        Ok(layout)
    }
}

wire_enum! {
    /// `Reject::code` (design 15.1).
    pub enum RejectCode: u32 {
        /// Malformed Hello, wrong magic or another protocol major.
        ProtocolOrVersion = 1,
        Credentials = 2,
        RateLimit = 3,
        RetireBacklog = 4,
        ResourceFailure = 5,
    }
}

wire_struct! {
    /// Refusal of a Hello; the current session is untouched.
    pub struct Reject [8] {
        /// See [`RejectCode`].
        0 => code: u32,
        4 => _pad: Pad<4>,
    }
}
fixed_record!(Reject);

impl Reject {
    pub fn new(code: RejectCode) -> Self {
        Self {
            code: code.to_wire(),
            _pad: Pad::ZERO,
        }
    }

    /// The assigned code, or `None` for a value the design does not define.
    pub fn reject_code(&self) -> Option<RejectCode> {
        RejectCode::from_wire(self.code)
    }
}

wire_enum! {
    /// `Detach::code` (design 15.1).
    pub enum DetachReason: u32 {
        Replaced = 1,
        WatchdogTimeout = 2,
        ProtocolFault = 3,
        Administrative = 4,
        Budget = 5,
        Shutdown = 6,
    }
}

wire_struct! {
    /// The validator ended the session.
    pub struct Detach [8] {
        /// See [`DetachReason`].
        0 => code: u32,
        4 => _pad: Pad<4>,
    }
}
fixed_record!(Detach);

impl Detach {
    pub fn new(reason: DetachReason) -> Self {
        Self {
            code: reason.to_wire(),
            _pad: Pad::ZERO,
        }
    }

    /// The assigned reason, or `None` for a value the design does not
    /// define.
    pub fn reason(&self) -> Option<DetachReason> {
        DetachReason::from_wire(self.code)
    }
}

wire_struct! {
    /// The runner leaves. Nothing follows the generation.
    pub struct Goodbye [8] {
        0 => generation: u64,
    }
}
fixed_record!(Goodbye);

/// Longest module name or version a ModuleInfo carries, in bytes.
pub const MODULE_TEXT_BYTES: usize = 64;

wire_struct! {
    /// The module's own name and version (`mev_module_info`, design 28.2
    /// item 4), runner to validator, optional, from protocol 1.1. Bound to
    /// the generation like Subscribe and sent at most once in a session.
    /// The bytes are whatever the module returned, cut to 64: the validator
    /// does not trust them and sanitises them itself.
    pub struct ModuleInfo [144] {
        0 => generation: u64,
        /// Bytes of `name` in use, at most 64.
        8 => name_len: u8,
        /// Bytes of `version` in use, at most 64.
        9 => version_len: u8,
        10 => _pad: Pad<6>,
        /// The first `name_len` bytes; the rest is zero.
        16 => name: [u8; 64],
        /// The first `version_len` bytes; the rest is zero.
        80 => version: [u8; 64],
    }
}

/// `text`, cut to [`MODULE_TEXT_BYTES`], in a zero-padded field with its
/// length.
fn module_text(text: &[u8]) -> (u8, [u8; MODULE_TEXT_BYTES]) {
    let mut field = [0u8; MODULE_TEXT_BYTES];
    let mut len = 0u8;
    for (to, from) in field.iter_mut().zip(text) {
        *to = *from;
        len = len.saturating_add(1);
    }
    (len, field)
}

/// The first `len` bytes of a text field. `None` if `len` is above the
/// field or a byte after it is not zero.
fn module_text_of(len: u8, field: &[u8; MODULE_TEXT_BYTES]) -> Option<&[u8]> {
    let (text, padding) = field.split_at_checked(usize::from(len))?;
    padding.iter().all(|byte| *byte == 0).then_some(text)
}

impl ModuleInfo {
    /// The frame for `generation`; each text is cut to its first 64 bytes.
    pub fn new(generation: u64, name: &[u8], version: &[u8]) -> Self {
        let (name_len, name) = module_text(name);
        let (version_len, version) = module_text(version);
        Self {
            generation,
            name_len,
            version_len,
            _pad: Pad::ZERO,
            name,
            version,
        }
    }

    /// The module's name as it was sent. `None` for a value that did not
    /// come out of [`ModuleInfo::parse`] and has a length above the field
    /// or a non-zero byte after it.
    pub fn name_bytes(&self) -> Option<&[u8]> {
        module_text_of(self.name_len, &self.name)
    }

    /// The module's version as it was sent; see [`Self::name_bytes`].
    pub fn version_bytes(&self) -> Option<&[u8]> {
        module_text_of(self.version_len, &self.version)
    }

    fn check(&self) -> Result<(), WireError> {
        if usize::from(self.name_len) > MODULE_TEXT_BYTES
            || usize::from(self.version_len) > MODULE_TEXT_BYTES
        {
            return Err(WireError::Length);
        }
        match (self.name_bytes(), self.version_bytes()) {
            (Some(_), Some(_)) => Ok(()),
            _ => Err(WireError::NonZeroPadding),
        }
    }

    /// Parses the payload; see [`Framing`]. A length above 64 is
    /// [`WireError::Length`], a non-zero byte after a text
    /// [`WireError::NonZeroPadding`].
    pub fn parse(bytes: &[u8], framing: Framing) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let value = Self::read(&mut r)?;
        value.check()?;
        r.finish(framing)?;
        Ok(value)
    }

    /// Encodes the exact payload into `out` and returns its length. A value
    /// [`ModuleInfo::parse`] would refuse is refused here the same way and
    /// nothing is written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        self.check()?;
        let mut w = Writer::new(out);
        self.write(&mut w)?;
        Ok(w.finish())
    }

    /// Length of the whole frame, header included.
    pub const FRAME_BYTES: usize = FRAME_HEADER_BYTES.saturating_add(Self::SIZE);

    /// Encodes the frame, header included, into `out`. Returns its length.
    /// Refuses what [`ModuleInfo::encode`] refuses.
    pub fn encode_frame(&self, out: &mut [u8]) -> Result<usize, WireError> {
        self.check()?;
        let mut w = Writer::new(out);
        write_header(&mut w, FrameKind::ModuleInfo, Self::SIZE)?;
        self.write(&mut w)?;
        Ok(w.finish())
    }
}

/// A Subscribe frame: the generation envelope and the validated 5.5 body.
#[derive(Clone, Copy, Debug)]
pub struct SubscribeFrame<'a> {
    pub generation: u64,
    pub body: SubscribeView<'a>,
    /// The body as it is on the wire: what the ABI's `subscribe` takes.
    pub body_bytes: &'a [u8],
}

/// A decoded control frame. The variants differ a lot in size; the value is
/// short-lived on a cold path.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug)]
pub enum Frame<'a> {
    Hello(Hello),
    Welcome(Welcome),
    Reject(Reject),
    Subscribe(SubscribeFrame<'a>),
    Goodbye(Goodbye),
    Detach(Detach),
    ModuleInfo(ModuleInfo),
}

impl<'a> Frame<'a> {
    /// Decodes the payload that followed a validated header. `payload` must
    /// be exactly [`FrameHead::payload_len`] bytes.
    pub fn parse_payload(head: FrameHead, payload: &'a [u8]) -> Result<Self, ControlError> {
        if payload.len() < head.payload_len {
            return Err(ControlError::Truncated);
        }
        if payload.len() > head.payload_len {
            return Err(ControlError::TrailingBytes);
        }
        Ok(match head.kind {
            FrameKind::Hello => Self::Hello(Hello::parse(payload)?),
            FrameKind::Welcome => Self::Welcome(Welcome::parse(payload)?),
            FrameKind::ModuleInfo => Self::ModuleInfo(ModuleInfo::parse(payload, Framing::Exact)?),
            FrameKind::Reject => Self::Reject(Reject::parse(payload, Framing::Exact)?),
            FrameKind::Goodbye => Self::Goodbye(Goodbye::parse(payload, Framing::Exact)?),
            FrameKind::Detach => Self::Detach(Detach::parse(payload, Framing::Exact)?),
            FrameKind::Subscribe => {
                let mut r = Reader::new(payload);
                let generation = r.u64()?;
                let body_bytes = r.rest();
                // Header plus exactly the counted keys, counts within the
                // bounds of 5.5.
                let body = SubscribeView::parse(body_bytes)?;
                Self::Subscribe(SubscribeFrame {
                    generation,
                    body,
                    body_bytes,
                })
            }
        })
    }

    /// Decodes one whole frame: `bytes` is the header and exactly the
    /// payload it announces.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ControlError> {
        let (header, payload) = bytes
            .split_first_chunk::<FRAME_HEADER_BYTES>()
            .ok_or(ControlError::Truncated)?;
        Self::parse_payload(parse_header(header)?, payload)
    }

    pub fn kind(&self) -> FrameKind {
        match self {
            Self::Hello(_) => FrameKind::Hello,
            Self::Welcome(_) => FrameKind::Welcome,
            Self::Reject(_) => FrameKind::Reject,
            Self::Subscribe(_) => FrameKind::Subscribe,
            Self::Goodbye(_) => FrameKind::Goodbye,
            Self::Detach(_) => FrameKind::Detach,
            Self::ModuleInfo(_) => FrameKind::ModuleInfo,
        }
    }

    /// Encodes the frame, header included, into `out`. Returns its length.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        match self {
            Self::Hello(frame) => frame.encode_frame(out),
            Self::Welcome(frame) => frame.encode_frame(out),
            Self::Reject(frame) => frame.encode_frame(out),
            Self::Goodbye(frame) => frame.encode_frame(out),
            Self::Detach(frame) => frame.encode_frame(out),
            Self::ModuleInfo(frame) => frame.encode_frame(out),
            Self::Subscribe(frame) => {
                encode_subscribe_frame_from_body(out, frame.generation, frame.body_bytes)
            }
        }
    }
}

/// Writes the header of a frame whose payload is `payload_len` bytes.
fn write_header(w: &mut Writer<'_>, kind: FrameKind, payload_len: usize) -> Result<(), WireError> {
    let total = payload_len
        .checked_add(FRAME_HEADER_BYTES)
        .and_then(|total| u32::try_from(total).ok())
        .filter(|total| *total <= MAX_FRAME_BYTES)
        .ok_or(WireError::TooLong)?;
    FrameHeader {
        total_len: total,
        kind: kind.to_wire(),
    }
    .write(w)
}

macro_rules! fixed_frame {
    ($name:ident) => {
        impl $name {
            /// Length of the whole frame, header included.
            pub const FRAME_BYTES: usize = FRAME_HEADER_BYTES.saturating_add(Self::SIZE);

            /// Encodes the frame, header included, into `out`. Returns its
            /// length.
            pub fn encode_frame(&self, out: &mut [u8]) -> Result<usize, WireError> {
                let mut w = Writer::new(out);
                write_header(&mut w, FrameKind::$name, Self::SIZE)?;
                self.write(&mut w)?;
                Ok(w.finish())
            }
        }
    };
}

fixed_frame!(Hello);
// Welcome and ModuleInfo have their own `encode_frame`: they check their
// text fields.
fixed_frame!(Reject);
fixed_frame!(Goodbye);
fixed_frame!(Detach);

/// Length of a Subscribe frame with this many keys, header included. `None`
/// if a count is above its bound.
pub fn subscribe_frame_len(owner_programs: usize, accounts: usize) -> Option<usize> {
    let owner_programs = u32::try_from(owner_programs).ok()?;
    let accounts = u32::try_from(accounts).ok()?;
    if owner_programs > MAX_SUBSCRIBE_OWNER_PROGRAMS || accounts > MAX_SUBSCRIBE_ACCOUNTS {
        return None;
    }
    let keys = usize::try_from(owner_programs.checked_add(accounts)?).ok()?;
    keys.checked_mul(32)?
        .checked_add(SUBSCRIBE_FIXED_BYTES)?
        .checked_add(FRAME_HEADER_BYTES)
}

/// Encodes a Subscribe frame for `generation`. The two counts of the header
/// are taken from the slices. Returns the frame length.
pub fn encode_subscribe_frame(
    out: &mut [u8],
    generation: u64,
    header: &SubscribeHeader,
    owner_programs: &[[u8; 32]],
    accounts: &[[u8; 32]],
) -> Result<usize, WireError> {
    let total =
        subscribe_frame_len(owner_programs.len(), accounts.len()).ok_or(WireError::Count)?;
    let payload_len = total
        .checked_sub(FRAME_HEADER_BYTES)
        .ok_or(WireError::Length)?;
    let mut w = Writer::new(out);
    write_header(&mut w, FrameKind::Subscribe, payload_len)?;
    w.u64(generation)?;
    let at = w.finish();
    let body = out.get_mut(at..total).ok_or(WireError::NoSpace)?;
    let written = encode_subscribe(body, header, owner_programs, accounts)?;
    at.checked_add(written)
        .filter(|end| *end == total)
        .ok_or(WireError::Length)
}

/// Wraps a subscription body, as a module handed it to the ABI's
/// `subscribe`, into the Subscribe frame for `generation`. The body is
/// validated first: its length must be the header plus exactly the counted
/// keys. Returns the frame length.
pub fn encode_subscribe_frame_from_body(
    out: &mut [u8],
    generation: u64,
    body: &[u8],
) -> Result<usize, WireError> {
    SubscribeView::parse(body)?;
    let payload_len = body.len().checked_add(8).ok_or(WireError::TooLong)?;
    let mut w = Writer::new(out);
    write_header(&mut w, FrameKind::Subscribe, payload_len)?;
    w.u64(generation)?;
    w.bytes(body)?;
    Ok(w.finish())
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
    use {
        super::*,
        crate::layout::{LAYOUT_VERSION, LayoutConfig},
        proptest::prelude::*,
    };

    /// Independent little-endian byte builder.
    #[derive(Default)]
    struct B(Vec<u8>);

    impl B {
        fn u32(mut self, value: u32) -> Self {
            for shift in [0, 8, 16, 24] {
                self.0.push((value >> shift) as u8);
            }
            self
        }

        fn u64(mut self, value: u64) -> Self {
            for shift in [0, 8, 16, 24, 32, 40, 48, 56] {
                self.0.push((value >> shift) as u8);
            }
            self
        }

        fn fill(mut self, byte: u8, count: usize) -> Self {
            self.0.extend(std::iter::repeat_n(byte, count));
            self
        }

        fn bytes(mut self, bytes: &[u8]) -> Self {
            self.0.extend_from_slice(bytes);
            self
        }
    }

    fn header(total: u32, kind: u32) -> [u8; 8] {
        B::default().u32(total).u32(kind).0.try_into().unwrap()
    }

    fn layout() -> Layout {
        Layout::new(&LayoutConfig::default()).unwrap()
    }

    fn welcome() -> Welcome {
        Welcome::new(
            0x0102_0304_0506_0708,
            &layout(),
            [0xA5; 32],
            "4.5.0-jito",
            &Limits::default(),
        )
        .unwrap()
    }

    fn hello_bytes() -> Vec<u8> {
        B::default()
            .u32(32)
            .u32(1)
            .bytes(b"RINOMEV2")
            .u32(0x0001_0006)
            .u32(0)
            .u32(0x1234_5678)
            .u32(0)
            .0
    }

    fn welcome_bytes_v1_3() -> Vec<u8> {
        const MIB: u64 = 1 << 20;
        B::default()
            .u32(224)
            .u32(2)
            .u64(0x0102_0304_0506_0708)
            .u32(1)
            .u32(64)
            // v_bytes, r_bytes
            .u64(2 * MIB + 64 * 16 * MIB + 8 * MIB)
            .u64(12 * MIB)
            // feed, inject and query capacities
            .u64(16 * MIB)
            .u64(MIB)
            .u64(8 * MIB)
            // feed_headers_offset, feed_data_offset, feed_stride
            .u64(4096)
            .u64(2 * MIB)
            .u64(16 * MIB)
            // feed_tails_offset, inject header and data
            .u64(4096)
            .u64(4096 + 65 * 128)
            .u64(2 * MIB)
            // query-request header and data, query-response data
            .u64(4096 + 66 * 128)
            .u64(4 * MIB)
            .u64(2 * MIB + 64 * 16 * MIB)
            .fill(0xA5, 32)
            .bytes(b"4.5.0-jito")
            .fill(0, 22)
            .u32(65_536)
            .u32(262_144)
            .u32(1 << 20)
            // protocol 1.3, feed 1.0, shred version not stated
            .u32(0x0001_0003)
            .u32(0x0001_0000)
            .u32(0)
            .0
    }

    fn welcome_bytes_v1_4() -> Vec<u8> {
        let mut bytes = welcome_bytes_v1_3();
        // total_len = 232 (8-byte header + 224-byte 1.4 Welcome payload)
        bytes[..4].copy_from_slice(&232u32.to_le_bytes());
        // protocol 1.4
        bytes[212..216].copy_from_slice(&0x0001_0004u32.to_le_bytes());
        // deshred_ring_id = 0, _deshred_pad = 0
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes
    }

    fn welcome_bytes() -> Vec<u8> {
        let mut bytes = welcome_bytes_v1_4();
        // protocol 1.6 (same 224-byte payload; offset 220 is `capabilities = 0`)
        bytes[212..216].copy_from_slice(&0x0001_0006u32.to_le_bytes());
        bytes
    }

    /// Name "placeholder" and version "4.5.0" for generation 9.
    fn module_info_bytes() -> Vec<u8> {
        B::default()
            .u32(152)
            .u32(7)
            .u64(9)
            .bytes(&[11, 5])
            .fill(0, 6)
            .bytes(b"placeholder")
            .fill(0, 53)
            .bytes(b"4.5.0")
            .fill(0, 59)
            .0
    }

    fn reject_bytes() -> Vec<u8> {
        B::default().u32(16).u32(3).u32(3).u32(0).0
    }

    fn detach_bytes() -> Vec<u8> {
        B::default().u32(16).u32(6).u32(2).u32(0).0
    }

    fn goodbye_bytes() -> Vec<u8> {
        B::default().u32(16).u32(5).u64(0xFFFF_FFFF_0000_0007).0
    }

    /// Two owner programs and three accounts.
    fn subscribe_bytes() -> Vec<u8> {
        B::default()
            .u32(8 + 8 + 24 + 5 * 32)
            .u32(4)
            .u64(9)
            .u64(0x1_0000_0001)
            .u32(3)
            .u32(4096)
            .u32(2)
            .u32(3)
            .fill(0x11, 32)
            .fill(0x12, 32)
            .fill(0x21, 32)
            .fill(0x22, 32)
            .fill(0x23, 32)
            .0
    }

    fn subscribe_header() -> SubscribeHeader {
        SubscribeHeader {
            sub_version: 0x1_0000_0001,
            flags: 3,
            max_account_bytes: 4096,
            num_owner_programs: 0,
            num_accounts: 0,
        }
    }

    fn golden() -> Vec<(FrameKind, Vec<u8>)> {
        vec![
            (FrameKind::Hello, hello_bytes()),
            (FrameKind::Welcome, welcome_bytes()),
            (FrameKind::Reject, reject_bytes()),
            (FrameKind::Subscribe, subscribe_bytes()),
            (FrameKind::Goodbye, goodbye_bytes()),
            (FrameKind::Detach, detach_bytes()),
            (FrameKind::ModuleInfo, module_info_bytes()),
        ]
    }

    #[test]
    fn sizes_and_kinds_are_the_frozen_ones() {
        assert_eq!(MAGIC.to_le_bytes(), *b"RINOMEV2");
        assert_eq!((API_VERSION, LAYOUT_VERSION), (1, 1));
        assert_eq!((PROTOCOL_MAJOR, PROTOCOL_MINOR), (1, 6));
        assert_eq!(PROTOCOL_VERSION, 0x0001_0006);
        assert_eq!(crate::abi::FEED_VERSION, 0x0001_0000);
        assert_eq!(MAX_FRAME_BYTES, 4 * 1024 * 1024);
        assert_eq!(Hello::SIZE, 24);
        assert_eq!(WELCOME_V1_0_BYTES, 216);
        assert_eq!(Welcome::SIZE, 224);
        assert_eq!((Reject::SIZE, Detach::SIZE, Goodbye::SIZE), (8, 8, 8));
        assert_eq!(ModuleInfo::SIZE, 144);
        assert_eq!(Hello::FRAME_BYTES, 32);
        assert_eq!(Welcome::FRAME_BYTES, 232);
        assert_eq!(Reject::FRAME_BYTES, 16);
        assert_eq!(ModuleInfo::FRAME_BYTES, 152);
        assert_eq!(
            (MAX_HELLO_PAYLOAD_BYTES, MAX_WELCOME_PAYLOAD_BYTES),
            (256, 1024)
        );
        assert_eq!(
            (OPTIONAL_KIND_BIT, MAX_OPTIONAL_PAYLOAD_BYTES),
            (0x8000_0000, 4096)
        );
        for (value, kind) in [
            (1, FrameKind::Hello),
            (2, FrameKind::Welcome),
            (3, FrameKind::Reject),
            (4, FrameKind::Subscribe),
            (5, FrameKind::Goodbye),
            (6, FrameKind::Detach),
            (7, FrameKind::ModuleInfo),
        ] {
            assert_eq!(FrameKind::from_wire(value), Some(kind));
            assert_eq!(kind.to_wire(), value);
            // Only ModuleInfo came after 1.0.
            assert_eq!(kind.since_minor(), u16::from(value == 7));
        }
        assert_eq!(FrameKind::from_wire(0), None);
        assert_eq!(FrameKind::from_wire(8), None);
        for kind in [
            FrameKind::Hello,
            FrameKind::Subscribe,
            FrameKind::Goodbye,
            FrameKind::ModuleInfo,
        ] {
            assert_eq!(kind.sender(), Peer::Runner);
        }
        for kind in [FrameKind::Welcome, FrameKind::Reject, FrameKind::Detach] {
            assert_eq!(kind.sender(), Peer::Validator);
        }
        for (value, code) in [
            (1, RejectCode::ProtocolOrVersion),
            (2, RejectCode::Credentials),
            (3, RejectCode::RateLimit),
            (4, RejectCode::RetireBacklog),
            (5, RejectCode::ResourceFailure),
        ] {
            assert_eq!(RejectCode::from_wire(value), Some(code));
            assert_eq!(Reject::new(code).code, value);
        }
        for (value, reason) in [
            (1, DetachReason::Replaced),
            (2, DetachReason::WatchdogTimeout),
            (3, DetachReason::ProtocolFault),
            (4, DetachReason::Administrative),
            (5, DetachReason::Budget),
            (6, DetachReason::Shutdown),
        ] {
            assert_eq!(DetachReason::from_wire(value), Some(reason));
            assert_eq!(Detach::new(reason).code, value);
        }
        assert_eq!(RejectCode::from_wire(0), None);
        assert_eq!(RejectCode::from_wire(6), None);
        assert_eq!(DetachReason::from_wire(0), None);
        assert_eq!(DetachReason::from_wire(7), None);
    }

    #[test]
    fn golden_bytes_decode_to_the_expected_values() {
        let bytes = hello_bytes();
        let Frame::Hello(hello) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Hello");
        };
        assert_eq!(hello, Hello::new(0x1234_5678));
        assert_eq!(hello.check(), Ok(6));

        let bytes = welcome_bytes();
        let Frame::Welcome(decoded) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Welcome");
        };
        assert_eq!(decoded, welcome());
        assert_eq!(decoded.validate(), Ok(layout()));
        assert_eq!(decoded.limits(), Limits::default());
        assert_eq!(decoded.validator_version(), Some("4.5.0-jito"));
        assert_eq!(decoded.identity, [0xA5; 32]);
        assert_eq!(decoded.feed_ring_count, 64);
        assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
        assert_eq!(decoded.negotiated_minor(), Some(6));
        assert_eq!(decoded.feed_version, crate::abi::FEED_VERSION_1_0);
        assert_eq!(decoded.deshred_ring_id, 0);
        assert_eq!(decoded.capabilities, 0);
        assert!(!decoded.inject_enabled());
        assert!(!decoded.gate_enabled());

        let bytes = module_info_bytes();
        let Frame::ModuleInfo(info) = Frame::parse(&bytes).unwrap() else {
            panic!("not a ModuleInfo");
        };
        assert_eq!(info, ModuleInfo::new(9, b"placeholder", b"4.5.0"));
        assert_eq!(info.generation, 9);
        assert_eq!(info.name_bytes(), Some(&b"placeholder"[..]));
        assert_eq!(info.version_bytes(), Some(&b"4.5.0"[..]));

        let bytes = reject_bytes();
        let Frame::Reject(reject) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Reject");
        };
        assert_eq!(reject.reject_code(), Some(RejectCode::RateLimit));

        let bytes = detach_bytes();
        let Frame::Detach(detach) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Detach");
        };
        assert_eq!(detach.reason(), Some(DetachReason::WatchdogTimeout));

        let bytes = goodbye_bytes();
        let Frame::Goodbye(goodbye) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Goodbye");
        };
        assert_eq!(goodbye.generation, 0xFFFF_FFFF_0000_0007);

        let bytes = subscribe_bytes();
        let Frame::Subscribe(subscribe) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Subscribe");
        };
        assert_eq!(subscribe.generation, 9);
        assert_eq!(subscribe.body.header.sub_version, 0x1_0000_0001);
        assert!(subscribe.body.header.full_write_set());
        assert!(subscribe.body.header.want_deshred());
        assert_eq!(subscribe.body.header.max_account_bytes, 4096);
        let owners: Vec<[u8; 32]> = subscribe.body.owner_programs.iter().copied().collect();
        assert_eq!(owners, [[0x11; 32], [0x12; 32]]);
        let accounts: Vec<[u8; 32]> = subscribe.body.accounts.iter().copied().collect();
        assert_eq!(accounts, [[0x21; 32], [0x22; 32], [0x23; 32]]);
        assert_eq!(subscribe.body_bytes, &bytes[16..]);
    }

    #[test]
    fn encoders_produce_the_golden_bytes() {
        let mut out = [0u8; 512];
        let n = Hello::new(0x1234_5678).encode_frame(&mut out).unwrap();
        assert_eq!(&out[..n], hello_bytes());
        let n = welcome().encode_frame(&mut out).unwrap();
        assert_eq!(&out[..n], welcome_bytes());
        let n = ModuleInfo::new(9, b"placeholder", b"4.5.0")
            .encode_frame(&mut out)
            .unwrap();
        assert_eq!(&out[..n], module_info_bytes());
        let n = Reject::new(RejectCode::RateLimit)
            .encode_frame(&mut out)
            .unwrap();
        assert_eq!(&out[..n], reject_bytes());
        let n = Detach::new(DetachReason::WatchdogTimeout)
            .encode_frame(&mut out)
            .unwrap();
        assert_eq!(&out[..n], detach_bytes());
        let n = Goodbye {
            generation: 0xFFFF_FFFF_0000_0007,
        }
        .encode_frame(&mut out)
        .unwrap();
        assert_eq!(&out[..n], goodbye_bytes());
        let n = encode_subscribe_frame(
            &mut out,
            9,
            &subscribe_header(),
            &[[0x11; 32], [0x12; 32]],
            &[[0x21; 32], [0x22; 32], [0x23; 32]],
        )
        .unwrap();
        assert_eq!(&out[..n], subscribe_bytes());

        // Dirty scratch: every byte of a frame is written, padding included.
        for (_, bytes) in golden() {
            let mut dirty = [0xEEu8; 512];
            let n = Frame::parse(&bytes).unwrap().encode(&mut dirty).unwrap();
            assert_eq!(&dirty[..n], bytes);
            assert!(dirty[n..].iter().all(|byte| *byte == 0xEE));
        }
    }

    #[test]
    fn every_frame_rejects_truncation_extension_and_short_buffers() {
        for (kind, bytes) in golden() {
            let frame = Frame::parse(&bytes).unwrap();
            assert_eq!(frame.kind(), kind);
            for len in 0..bytes.len() {
                assert_eq!(
                    Frame::parse(&bytes[..len]).unwrap_err(),
                    ControlError::Truncated,
                    "{kind:?} cut to {len}"
                );
                let mut out = vec![0u8; len];
                assert_eq!(
                    frame.encode(&mut out),
                    Err(WireError::NoSpace),
                    "{kind:?} into {len}"
                );
            }
            for extra in [1, 8, 32] {
                let mut longer = bytes.clone();
                longer.extend(std::iter::repeat_n(0, extra));
                assert_eq!(
                    Frame::parse(&longer).unwrap_err(),
                    ControlError::TrailingBytes,
                    "{kind:?} plus {extra}"
                );
            }
            // The header alone decides the length of the payload.
            let head = parse_header(bytes[..8].try_into().unwrap()).unwrap();
            assert_eq!(head.kind(), kind);
            assert_eq!(head.payload_len(), bytes.len() - 8);
            let (min, max) = kind.payload_bounds();
            assert!((min..=max).contains(&head.payload_len()));
        }
    }

    #[test]
    fn header_bounds_are_checked_before_the_payload_exists() {
        // The 4 MiB bound comes first, whatever the kind says.
        for kind in [0, 1, 4, 7, u32::MAX] {
            for total in [MAX_FRAME_BYTES + 1, 1 << 30, u32::MAX] {
                assert_eq!(
                    parse_header(&header(total, kind)),
                    Err(ControlError::Oversize)
                );
            }
        }
        // Below the header.
        for total in 0..8 {
            assert_eq!(parse_header(&header(total, 1)), Err(ControlError::Length));
        }
        // Unknown kinds, at any plausible length.
        for kind in [0, 8, 9, 0x100, 0x8000_0001, u32::MAX] {
            for total in [8, 16, 32, MAX_FRAME_BYTES] {
                assert_eq!(
                    parse_header(&header(total, kind)),
                    Err(ControlError::UnknownKind)
                );
            }
        }
        // A frame that may grow: its layout plus whole 8-byte steps, up to
        // its cap.
        for (kind, least, most) in [(1, 32u32, 264u32), (2, 224, 1032)] {
            for total in (least..=most).step_by(8) {
                let head = parse_header(&header(total, kind)).unwrap();
                assert_eq!(head.payload_len(), total as usize - 8);
            }
            for total in [
                8,
                least - 8,
                least - 1,
                least + 1,
                least + 4,
                most - 1,
                most + 1,
                most + 8,
                MAX_FRAME_BYTES,
            ] {
                assert_eq!(
                    parse_header(&header(total, kind)),
                    Err(ControlError::Length),
                    "kind {kind} total {total}"
                );
            }
        }
        // A fixed frame has exactly one length.
        for (kind, exact) in [(3, 16u32), (5, 16), (6, 16), (7, 152)] {
            assert!(parse_header(&header(exact, kind)).is_ok());
            for total in [
                8,
                exact - 8,
                exact - 1,
                exact + 1,
                exact + 8,
                exact + 32,
                MAX_FRAME_BYTES,
            ] {
                assert_eq!(
                    parse_header(&header(total, kind)),
                    Err(ControlError::Length),
                    "kind {kind} total {total}"
                );
            }
        }
        // Subscribe: 40 bytes plus whole keys, at most 256 + 65,536 of them.
        let max = (MAX_SUBSCRIBE_PAYLOAD_BYTES + 8) as u32;
        assert_eq!(max, 40 + 32 * (256 + 65_536));
        for total in [40, 72, 40 + 32 * 1000, max] {
            let head = parse_header(&header(total, 4)).unwrap();
            assert_eq!(head.payload_len(), total as usize - 8);
        }
        for total in [
            8,
            16,
            39,
            41,
            48,
            56,
            71,
            73,
            max + 1,
            max + 32,
            MAX_FRAME_BYTES,
        ] {
            assert_eq!(
                parse_header(&header(total, 4)),
                Err(ControlError::Length),
                "subscribe total {total}"
            );
        }
        // A payload of another length than announced is never decoded.
        let head = parse_header(&header(16, 5)).unwrap();
        assert_eq!(
            Frame::parse_payload(head, &[0; 7]).unwrap_err(),
            ControlError::Truncated
        );
        assert_eq!(
            Frame::parse_payload(head, &[0; 9]).unwrap_err(),
            ControlError::TrailingBytes
        );
        assert!(Frame::parse_payload(head, &[0; 8]).is_ok());
    }

    #[test]
    fn reserved_bytes_must_be_zero() {
        let cases: [(Vec<u8>, std::ops::Range<usize>); 5] = [
            (hello_bytes(), 28..32),
            // Welcome 1.4 has 4 reserved bytes after `deshred_ring_id`.
            (welcome_bytes_v1_4(), 228..232),
            // Welcome 1.5 assigns bit 0 of `capabilities` (byte 228); bytes 229..232 stay 0.
            (welcome_bytes(), 229..232),
            (reject_bytes(), 12..16),
            (detach_bytes(), 12..16),
        ];
        for (bytes, padding) in cases {
            for at in padding {
                for value in [1, 0x80, 0xFF] {
                    let mut bad = bytes.clone();
                    bad[at] = value;
                    assert_eq!(
                        Frame::parse(&bad).unwrap_err(),
                        ControlError::Body(WireError::NonZeroPadding),
                        "byte {at}"
                    );
                }
            }
        }
        // Reserved bits 2..7 in byte 228 of Welcome 1.6 are also rejected.
        for bit in 2..8u8 {
            let mut bad = welcome_bytes();
            bad[228] = 1 << bit;
            assert_eq!(
                Frame::parse(&bad).unwrap_err(),
                ControlError::Body(WireError::NonZeroPadding),
                "welcome 1.6 capability bit {bit}"
            );
        }
    }

    #[test]
    fn unassigned_codes_and_flags_are_returned_raw() {
        let mut bytes = reject_bytes();
        bytes[8..12].copy_from_slice(&77u32.to_le_bytes());
        let Frame::Reject(reject) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Reject");
        };
        assert_eq!((reject.code, reject.reject_code()), (77, None));

        let mut bytes = detach_bytes();
        bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        let Frame::Detach(detach) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Detach");
        };
        assert_eq!((detach.code, detach.reason()), (0, None));

        // Hello: the codec returns what was sent; the handshake check
        // decides.
        let mut bytes = hello_bytes();
        bytes[20..24].copy_from_slice(&0x8000_0001u32.to_le_bytes());
        let Frame::Hello(hello) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Hello");
        };
        assert_eq!(hello.flags, 0x8000_0001);
        assert_eq!(hello.check(), Ok(6));
        // Another major, the scalar 1 of the builds before 28.7 included.
        for version in [0, 1, 0xFFFF, 0x0002_0000, 0x0002_0001, u32::MAX] {
            let mut bytes = hello_bytes();
            bytes[16..20].copy_from_slice(&version.to_le_bytes());
            let Frame::Hello(hello) = Frame::parse(&bytes).unwrap() else {
                panic!("not a Hello");
            };
            assert_eq!(hello.check(), Err(HelloError::Major));
        }
        let mut bytes = hello_bytes();
        bytes[8] = b'r';
        let Frame::Hello(hello) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Hello");
        };
        assert_eq!(hello.check(), Err(HelloError::Magic));
    }

    #[test]
    fn subscribe_at_the_maximum_and_one_above() {
        let owners: Vec<[u8; 32]> = (0..256u32)
            .map(|i| {
                let mut key = [0x40u8; 32];
                key[..4].copy_from_slice(&i.to_le_bytes());
                key
            })
            .collect();
        let accounts: Vec<[u8; 32]> = (0..65_536u32)
            .map(|i| {
                let mut key = [0x80u8; 32];
                key[..4].copy_from_slice(&i.to_le_bytes());
                key
            })
            .collect();
        let total = subscribe_frame_len(owners.len(), accounts.len()).unwrap();
        assert_eq!(total, 2_105_384);
        assert!(total <= MAX_FRAME_BYTES as usize);
        let mut out = vec![0xEEu8; total];
        let header = SubscribeHeader {
            sub_version: u64::MAX,
            ..subscribe_header()
        };
        assert_eq!(
            encode_subscribe_frame(&mut out, 5, &header, &owners, &accounts),
            Ok(total)
        );
        let head = parse_header(out[..8].try_into().unwrap()).unwrap();
        assert_eq!(head.payload_len(), MAX_SUBSCRIBE_PAYLOAD_BYTES);
        let Frame::Subscribe(frame) = Frame::parse(&out).unwrap() else {
            panic!("not a Subscribe");
        };
        assert_eq!(frame.generation, 5);
        assert_eq!(frame.body.header.sub_version, u64::MAX);
        assert_eq!(frame.body.header.num_owner_programs, 256);
        assert_eq!(frame.body.header.num_accounts, 65_536);
        assert_eq!(frame.body.owner_programs.len(), 256);
        assert_eq!(frame.body.accounts.len(), 65_536);
        assert_eq!(frame.body.owner_programs.get(255), Some(&owners[255]));
        assert_eq!(frame.body.accounts.get(0), Some(&accounts[0]));
        assert_eq!(frame.body.accounts.get(65_535), Some(&accounts[65_535]));
        // One byte short of the buffer: nothing is produced.
        assert_eq!(
            encode_subscribe_frame(&mut out[..total - 1], 5, &header, &owners, &accounts),
            Err(WireError::NoSpace)
        );

        // One key too many on either list.
        let mut more_owners = owners.clone();
        more_owners.push([1; 32]);
        let mut more_accounts = accounts.clone();
        more_accounts.push([1; 32]);
        let mut big = vec![0u8; total + 64];
        assert_eq!(subscribe_frame_len(257, 0), None);
        assert_eq!(subscribe_frame_len(0, 65_537), None);
        assert_eq!(
            encode_subscribe_frame(&mut big, 5, &header, &more_owners, &accounts),
            Err(WireError::Count)
        );
        assert_eq!(
            encode_subscribe_frame(&mut big, 5, &header, &owners, &more_accounts),
            Err(WireError::Count)
        );
        // The same on the wire: lengths that are consistent with the counts
        // but with a count above its bound.
        let frame = |owners: u32, accounts: u32| {
            let keys = (owners + accounts) as usize;
            B::default()
                .u32((40 + 32 * keys) as u32)
                .u32(4)
                .u64(5)
                .u64(1)
                .u32(0)
                .u32(0)
                .u32(owners)
                .u32(accounts)
                .fill(7, 32 * keys)
                .0
        };
        assert!(Frame::parse(&frame(256, 3)).is_ok());
        assert_eq!(
            Frame::parse(&frame(257, 0)).unwrap_err(),
            ControlError::Body(WireError::Count)
        );
        // 65,537 accounts fit the frame bound only without owner programs.
        assert_eq!(
            Frame::parse(&frame(0, 65_537)).unwrap_err(),
            ControlError::Body(WireError::Count)
        );
        assert!(Frame::parse(&frame(0, 65_536)).is_ok());
    }

    #[test]
    fn subscribe_length_must_match_the_counts_exactly() {
        let good = subscribe_bytes();
        let with_counts = |owners: u32, accounts: u32| {
            let mut bytes = good.clone();
            bytes[32..36].copy_from_slice(&owners.to_le_bytes());
            bytes[36..40].copy_from_slice(&accounts.to_le_bytes());
            Frame::parse(&bytes).map(|_| ()).unwrap_err()
        };
        // Five keys are present.
        assert_eq!(with_counts(2, 4), ControlError::Body(WireError::Truncated));
        assert_eq!(with_counts(3, 3), ControlError::Body(WireError::Truncated));
        assert_eq!(
            with_counts(2, 2),
            ControlError::Body(WireError::TrailingBytes)
        );
        assert_eq!(
            with_counts(0, 0),
            ControlError::Body(WireError::TrailingBytes)
        );
        assert_eq!(
            with_counts(u32::MAX, 3),
            ControlError::Body(WireError::Count)
        );
        assert_eq!(
            with_counts(2, u32::MAX),
            ControlError::Body(WireError::Count)
        );
        // The same five keys split differently are a different, valid
        // subscription.
        let mut bytes = good.clone();
        bytes[32..36].copy_from_slice(&5u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&0u32.to_le_bytes());
        let Frame::Subscribe(frame) = Frame::parse(&bytes).unwrap() else {
            panic!("not a Subscribe");
        };
        assert_eq!(frame.body.owner_programs.len(), 5);
        assert!(frame.body.accounts.is_empty());

        // No keys at all.
        let mut out = [0u8; 64];
        let n = encode_subscribe_frame(&mut out, 1, &subscribe_header(), &[], &[]).unwrap();
        assert_eq!(n, 40);
        let Frame::Subscribe(frame) = Frame::parse(&out[..n]).unwrap() else {
            panic!("not a Subscribe");
        };
        assert!(frame.body.owner_programs.is_empty() && frame.body.accounts.is_empty());
    }

    #[test]
    fn abi_subscribe_body_and_socket_frame_differ_by_the_envelope_only() {
        // What a module hands to the ABI's `subscribe`: header and keys.
        let mut body = [0u8; 256];
        let body_len = encode_subscribe(
            &mut body,
            &subscribe_header(),
            &[[0x11; 32], [0x12; 32]],
            &[[0x21; 32], [0x22; 32], [0x23; 32]],
        )
        .unwrap();
        let body = &body[..body_len];
        assert_eq!(body_len, 24 + 5 * 32);
        assert!(SubscribeView::parse(body).is_ok());

        // What the runner sends: frame header, generation, the same body.
        let mut frame = [0u8; 256];
        let n = encode_subscribe_frame_from_body(&mut frame, 9, body).unwrap();
        let frame = &frame[..n];
        assert_eq!(frame, subscribe_bytes());
        assert_eq!(n, 8 + 8 + body_len);
        assert_eq!(&frame[16..], body);

        // Neither is accepted in the other's place.
        assert!(Frame::parse(body).is_err());
        assert!(SubscribeView::parse(frame).is_err());
        assert!(SubscribeView::parse(&frame[8..]).is_err());
        // A Subscribe payload without the generation in front.
        let mut no_envelope = B::default().u32((8 + body_len) as u32).u32(4).0;
        no_envelope.extend_from_slice(body);
        assert!(Frame::parse(&no_envelope).is_err());

        // A body the ABI must refuse is not wrapped either.
        let mut out = [0u8; 256];
        for bad in [&body[..body_len - 1], &body[..23], &[][..]] {
            assert_eq!(
                encode_subscribe_frame_from_body(&mut out, 9, bad),
                Err(WireError::Truncated)
            );
        }
        let mut long = body.to_vec();
        long.push(0);
        assert_eq!(
            encode_subscribe_frame_from_body(&mut out, 9, &long),
            Err(WireError::TrailingBytes)
        );
        assert_eq!(
            encode_subscribe_frame_from_body(&mut out[..n - 1], 9, body),
            Err(WireError::NoSpace)
        );
    }

    #[test]
    fn welcome_is_validated_by_recomputing_the_layout() {
        let good = welcome();
        assert_eq!(good.validate(), Ok(layout()));
        assert_eq!(good.layout(), layout().welcome());

        // Every layout field of the encoded frame, one at a time. In frame
        // offsets: sizes at 24 and 32, capacities at 40 (feed), 48 (inject)
        // and 56 (query), offsets from 64.
        const MIB: u64 = 1 << 20;
        let bytes = welcome_bytes();
        let mutated = |offset: usize, value: u64| {
            let mut changed = bytes.clone();
            changed[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            let Frame::Welcome(welcome) = Frame::parse(&changed).unwrap() else {
                panic!("not a Welcome");
            };
            welcome
        };
        let mismatch = Err(WelcomeError::Layout(LayoutError::Mismatch));
        let ring_bytes = Err(WelcomeError::Layout(LayoutError::RingBytes));
        for offset in (24..136).step_by(8) {
            let original = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            let is_capacity = [40, 48, 56].contains(&offset);
            for value in [0, original - 8, original + 8, u64::MAX] {
                // Not a capacity any ring can have, or a size or offset
                // that does not follow from the capacities.
                let expected = if is_capacity { ring_bytes } else { mismatch };
                assert_eq!(
                    mutated(offset, value).validate(),
                    expected,
                    "offset {offset} value {value}"
                );
            }
            // A size or an offset that is aligned but belongs to another
            // layout.
            if !is_capacity {
                for value in [original * 2, original + 2 * MIB] {
                    assert_eq!(
                        mutated(offset, value).validate(),
                        mismatch,
                        "offset {offset} value {value}"
                    );
                }
            }
        }
        // Another valid capacity is inconsistent exactly when it moves
        // something the frame also states. Feed and query capacities do.
        assert_eq!(mutated(40, 32 * MIB).validate(), mismatch);
        assert_eq!(mutated(40, 8 * MIB).validate(), mismatch);
        assert_eq!(mutated(56, 16 * MIB).validate(), mismatch);
        assert_eq!(mutated(56, 4 * MIB).validate(), mismatch);
        assert_eq!(mutated(48, 4 * MIB).validate(), mismatch);
        // The inject ring starts at 2 MiB and the query-request ring at the
        // next 2 MiB boundary after it, so inject capacities up to 2 MiB
        // all give the offsets and sizes of the 1 MiB default. Such a
        // Welcome describes a different, equally valid geometry and is
        // accepted as that geometry.
        for inject_ring_bytes in [2 * MIB, MIB / 2, 4096] {
            let alternate = Layout::new(&LayoutConfig {
                inject_ring_bytes,
                ..LayoutConfig::default()
            })
            .unwrap();
            assert_ne!(alternate, layout());
            assert_eq!(alternate.inject_ring_bytes(), inject_ring_bytes);
            assert_eq!(alternate.inject_data(), (2 * MIB, inject_ring_bytes));
            assert_eq!(alternate.query_req_data(), (4 * MIB, 8 * MIB));
            assert_eq!(alternate.r_bytes(), 12 * MIB);
            let welcome = mutated(48, inject_ring_bytes);
            assert_eq!(welcome.validate(), Ok(alternate));
            // It is the Welcome a validator with that ring would send.
            assert_eq!(
                welcome,
                Welcome::new(
                    0x0102_0304_0506_0708,
                    &alternate,
                    [0xA5; 32],
                    "4.5.0-jito",
                    &Limits::default()
                )
                .unwrap()
            );
        }
        let with = |f: fn(&mut Welcome)| {
            let mut welcome = welcome();
            f(&mut welcome);
            welcome.validate()
        };
        assert_eq!(with(|w| w.generation = 0), Err(WelcomeError::Generation));
        assert_eq!(
            with(|w| w.layout_version = 2),
            Err(WelcomeError::Layout(LayoutError::Version))
        );
        for rings in [0, 3] {
            let mut welcome = welcome();
            welcome.feed_ring_count = rings;
            assert_eq!(
                welcome.validate(),
                Err(WelcomeError::Layout(LayoutError::RingCount))
            );
        }
        assert_eq!(
            with(|w| w.feed_ring_count = 65),
            Err(WelcomeError::Layout(LayoutError::Mismatch))
        );
        assert_eq!(
            with(|w| w.max_account_bytes = (1 << 20) + 1),
            Err(WelcomeError::Layout(LayoutError::Limits))
        );
        assert!(with(|w| w.max_record_bytes = 2 << 20).is_ok());
        assert!(with(|w| w.max_record_bytes = 4 << 20).is_ok());
        assert_eq!(
            with(|w| w.max_record_bytes = (4 << 20) + 1),
            Err(WelcomeError::Layout(LayoutError::Limits))
        );
        assert_eq!(
            with(|w| w.max_record_bytes = u32::MAX),
            Err(WelcomeError::Layout(LayoutError::Limits))
        );
        assert_eq!(
            with(|w| w.max_commit_call_bytes = (4 << 20) + 1),
            Err(WelcomeError::Layout(LayoutError::Limits))
        );
        // Zero budgets are values, not errors.
        assert!(with(|w| w.max_account_bytes = 0).is_ok());

        // K = 4, the smallest, and a Welcome for it.
        let small = Layout::new(&LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 4096,
            inject_ring_bytes: 4096,
            query_ring_bytes: 4096,
        })
        .unwrap();
        let welcome = Welcome::new(1, &small, [0; 32], "", &Limits::default()).unwrap();
        assert_eq!(welcome.validate(), Ok(small));
        assert_eq!(welcome.validator_version(), Some(""));
    }

    #[test]
    fn welcome_version_text_and_construction() {
        let build = |generation: u64, text: &str, limits: &Limits| {
            Welcome::new(generation, &layout(), [1; 32], text, limits)
        };
        assert_eq!(
            build(0, "x", &Limits::default()),
            Err(WelcomeError::Generation)
        );
        let full = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            build(1, full, &Limits::default())
                .unwrap()
                .validator_version(),
            Some(full)
        );
        assert_eq!(
            build(1, &format!("{full}x"), &Limits::default()),
            Err(WelcomeError::VersionText)
        );
        assert_eq!(
            build(1, "a\0b", &Limits::default()),
            Err(WelcomeError::VersionText)
        );
        for record in [2 << 20, 4 << 20] {
            let within = Limits {
                max_record_bytes: record,
                ..Limits::default()
            };
            assert!(build(1, "x", &within).is_ok(), "{record}");
        }
        let over = Limits {
            max_record_bytes: (4 << 20) + 1,
            ..Limits::default()
        };
        assert_eq!(
            build(1, "x", &over),
            Err(WelcomeError::Layout(LayoutError::Limits))
        );
    }

    #[test]
    fn welcome_version_field_is_nul_padded_on_the_wire() {
        // The version field is at 160 of the payload: 168..200 of the frame.
        let good = welcome_bytes();
        assert_eq!(&good[168..178], b"4.5.0-jito");
        assert!(good[178..200].iter().all(|byte| *byte == 0));
        let decode = |bytes: &[u8]| match Frame::parse(bytes) {
            Ok(Frame::Welcome(welcome)) => Ok(welcome),
            Ok(other) => panic!("not a Welcome: {other:?}"),
            Err(error) => Err(error),
        };
        let padding = Err(ControlError::Body(WireError::NonZeroPadding));

        // Exactly 32 bytes of text: no NUL, no padding, valid.
        let full: [u8; 32] = core::array::from_fn(|i| b'a' + (i as u8 % 26));
        let mut bytes = good.clone();
        bytes[168..200].copy_from_slice(&full);
        let welcome = decode(&bytes).unwrap();
        assert_eq!(welcome.validator_version_bytes(), Some(&full[..]));
        assert_eq!(
            welcome.validator_version(),
            Some(core::str::from_utf8(&full).unwrap())
        );
        assert_eq!(welcome.validate(), Ok(layout()));
        let mut out = [0xEEu8; Welcome::FRAME_BYTES];
        assert_eq!(welcome.encode_frame(&mut out), Ok(Welcome::FRAME_BYTES));
        assert_eq!(out[..], bytes[..]);

        // 32 bytes that are no text in any encoding: the wire has no
        // character-set rule, so the frame is valid and the raw bytes are
        // available; only the string form is absent.
        let mut bytes = good.clone();
        bytes[168..200].fill(0xFF);
        let welcome = decode(&bytes).unwrap();
        assert_eq!(welcome.validator_version_bytes(), Some(&[0xFF; 32][..]));
        assert_eq!(welcome.validator_version(), None);
        assert_eq!(welcome.validate(), Ok(layout()));
        assert_eq!(welcome.encode_frame(&mut out), Ok(Welcome::FRAME_BYTES));
        assert_eq!(out[..], bytes[..]);
        // The same for non-UTF-8 bytes in front of proper padding.
        let mut bytes = good.clone();
        bytes[168] = 0xFF;
        let welcome = decode(&bytes).unwrap();
        assert_eq!(
            welcome.validator_version_bytes(),
            Some(&b"\xFF.5.0-jito"[..])
        );
        assert_eq!(welcome.validator_version(), None);
        assert_eq!(welcome.validate(), Ok(layout()));

        // Empty text is 32 NUL bytes.
        let mut bytes = good.clone();
        bytes[168..200].fill(0);
        let welcome = decode(&bytes).unwrap();
        assert_eq!(welcome.validator_version_bytes(), Some(&b""[..]));
        assert_eq!(welcome.validator_version(), Some(""));

        // A NUL followed by anything but NUL is rejected when received:
        // right after the text, later, in the last byte, and after an
        // empty text.
        for (at, value) in [(179, b'x'), (190, 1), (199, 0x80), (169, b'x')] {
            let mut bytes = good.clone();
            if at == 169 {
                bytes[168..200].fill(0);
            }
            bytes[at] = value;
            assert_eq!(decode(&bytes), padding, "byte {at}");
        }
        // "a", NUL, "b" and nothing else.
        let mut bytes = good.clone();
        bytes[168..200].fill(0);
        bytes[168] = b'a';
        bytes[170] = b'b';
        assert_eq!(decode(&bytes), padding);

        // And it cannot be sent: a value set by hand is refused by every
        // encoder and by validation, and nothing is written.
        let noncanonical: [fn(&mut Welcome); 4] = [
            |w| w.validator_version[11] = b'x',
            |w| w.validator_version[31] = 1,
            |w| {
                w.validator_version = [0; 32];
                w.validator_version[1] = b'x';
            },
            |w| {
                w.validator_version = [0; 32];
                w.validator_version[0] = b'a';
                w.validator_version[2] = b'b';
            },
        ];
        for (index, edit) in noncanonical.into_iter().enumerate() {
            let mut welcome = self::welcome();
            edit(&mut welcome);
            assert_eq!(welcome.validator_version_bytes(), None, "{index}");
            assert_eq!(welcome.validator_version(), None, "{index}");
            assert_eq!(welcome.validate(), Err(WelcomeError::VersionText));
            let mut out = [0xEEu8; Welcome::FRAME_BYTES];
            assert_eq!(
                welcome.encode_frame(&mut out),
                Err(WireError::NonZeroPadding)
            );
            assert_eq!(welcome.encode(&mut out), Err(WireError::NonZeroPadding));
            assert_eq!(
                Frame::Welcome(welcome).encode(&mut out),
                Err(WireError::NonZeroPadding)
            );
            assert!(out.iter().all(|byte| *byte == 0xEE), "{index}");
        }
        // A hand-set value that is NUL-padded is sent as it is.
        let mut welcome = self::welcome();
        welcome.validator_version = [0; 32];
        welcome.validator_version[..3].copy_from_slice(b"1.0");
        let mut out = [0xEEu8; Welcome::FRAME_BYTES];
        assert_eq!(welcome.encode_frame(&mut out), Ok(Welcome::FRAME_BYTES));
        assert_eq!(decode(&out).unwrap().validator_version(), Some("1.0"));
    }

    /// The decoded Welcome is what the mapping code takes, and the real
    /// file sizes decide.
    #[cfg(target_os = "linux")]
    #[test]
    fn decoded_welcome_attaches_only_to_files_of_its_sizes() {
        use crate::shm::{RunnerRegions, ShmError, ValidatorRegion};

        let config = LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 65_536,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 65_536,
        };
        let limits = Limits::default();
        let region = ValidatorRegion::create(&config, &limits).unwrap();
        let session = region.new_session(3).unwrap();
        let fds = || {
            (
                region.fd().try_clone_to_owned().unwrap(),
                session.fd().try_clone_to_owned().unwrap(),
            )
        };

        let mut wire = [0u8; Welcome::FRAME_BYTES];
        Welcome::new(3, region.layout(), [9; 32], "test", &limits)
            .unwrap()
            .encode_frame(&mut wire)
            .unwrap();
        let Frame::Welcome(welcome) = Frame::parse(&wire).unwrap() else {
            panic!("not a Welcome");
        };
        assert_eq!(welcome.validate().unwrap(), *region.layout());
        let (v, r) = fds();
        let runner = RunnerRegions::attach(
            v,
            r,
            &welcome.layout(),
            &welcome.limits(),
            welcome.generation,
        )
        .unwrap();
        drop(runner);

        // A Welcome that is consistent in itself but describes larger
        // rings than the files hold: the layout check passes, fstat does
        // not.
        let other = Layout::new(&LayoutConfig {
            feed_ring_bytes: 4 << 20,
            ..config
        })
        .unwrap();
        let lying = Welcome::new(3, &other, [9; 32], "test", &limits).unwrap();
        assert_eq!(lying.validate(), Ok(other));
        let (v, r) = fds();
        assert!(matches!(
            RunnerRegions::attach(v, r, &lying.layout(), &lying.limits(), lying.generation),
            Err(ShmError::Size { .. })
        ));
        // Generation 0 never attaches.
        let (v, r) = fds();
        assert!(matches!(
            RunnerRegions::attach(v, r, &welcome.layout(), &welcome.limits(), 0),
            Err(ShmError::Generation)
        ));
    }

    /// The runner's local layout limits, through its two entry points:
    /// [`Welcome::validate`] and `RunnerRegions::attach`.
    #[cfg(target_os = "linux")]
    mod local_limits {
        use {
            super::*,
            crate::{
                layout::RunnerLayoutLimits,
                shm::{RunnerRegions, ShmError, ValidatorRegion},
            },
        };

        /// The only files ever created here: 12 MiB of V, 6 MiB of R.
        const SMALL: LayoutConfig = LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 65_536,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 65_536,
        };

        /// `feed_ring_count` rings of `feed_ring_bytes` over the inbound
        /// rings of [`SMALL`]: 2 MiB of V per small ring.
        fn feed(feed_ring_count: u32, feed_ring_bytes: u64) -> LayoutConfig {
            LayoutConfig {
                feed_ring_count,
                feed_ring_bytes,
                ..SMALL
            }
        }

        fn welcome(claimed: &LayoutConfig) -> Welcome {
            let layout = Layout::new(claimed).unwrap();
            Welcome::new(3, &layout, [9; 32], "test", &Limits::default()).unwrap()
        }

        #[derive(Debug, PartialEq, Eq)]
        enum Claim {
            /// Validated and attached.
            Attached,
            /// Within the local limits: validated, and `attach` went on to
            /// the real files, which do not have the claimed sizes.
            FileSizes,
            /// Refused on the local limits, before any file was looked at.
            LocalLimits,
        }

        /// What the runner makes of the Welcome a validator would send for
        /// `claimed`, with the files of a real region of [`SMALL`]. The two
        /// entry points must agree.
        fn claim(claimed: &LayoutConfig) -> Claim {
            let region = ValidatorRegion::create(&SMALL, &Limits::default()).unwrap();
            let session = region.new_session(3).unwrap();
            let welcome = welcome(claimed);
            let attached = RunnerRegions::attach(
                region.fd().try_clone_to_owned().unwrap(),
                session.fd().try_clone_to_owned().unwrap(),
                &welcome.layout(),
                &welcome.limits(),
                welcome.generation,
            )
            .map(|_| ());
            let refused = WelcomeError::Layout(LayoutError::Limits);
            match (welcome.validate(), attached) {
                (Ok(_), Ok(())) => Claim::Attached,
                (Ok(_), Err(ShmError::Size { .. })) => Claim::FileSizes,
                (Err(error), Err(ShmError::Layout(LayoutError::Limits))) if error == refused => {
                    Claim::LocalLimits
                }
                (validated, _) => panic!("{claimed:?}: {validated:?}, and attach disagrees"),
            }
        }

        /// Without configuration: 1024 feed rings and 16 GiB per region.
        #[test]
        fn defaults_bound_what_a_runner_validates_and_attaches() {
            assert_eq!(claim(&SMALL), Claim::Attached);
            assert_eq!(claim(&feed(1024, 65_536)), Claim::FileSizes);
            assert_eq!(claim(&feed(1025, 65_536)), Claim::LocalLimits);
            // 15 GiB + 4 MiB of V, then 16 GiB + 4 MiB.
            assert_eq!(claim(&feed(15, 1 << 30)), Claim::FileSizes);
            assert_eq!(claim(&feed(16, 1 << 30)), Claim::LocalLimits);
        }

        /// The limits are one value per process, fixed by the first
        /// `install` or the first read, so each case runs in a re-executed
        /// copy of this test binary.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn limits_are_fixed_at_startup_and_govern_validate_and_attach() {
            const CHILD_ENV: &str = "MEV_API_CONTROL_LIMITS_CHILD";
            // Told apart from a failed test (101) and from no test run (0).
            const CHILD_DONE: i32 = 17;

            if let Some(mode) = std::env::var_os(CHILD_ENV) {
                let defaults = RunnerLayoutLimits::default();
                let raised = RunnerLayoutLimits {
                    max_feed_rings: 4096,
                    max_region_bytes: 64 << 30,
                };
                let tightened = RunnerLayoutLimits {
                    max_feed_rings: 4,
                    max_region_bytes: 16 << 20,
                };
                match mode.to_str() {
                    Some("raised") => {
                        // A Welcome refused on its generation never gets to
                        // the limits and does not fix them.
                        let mut inactive = welcome(&SMALL);
                        inactive.generation = 0;
                        assert_eq!(inactive.validate(), Err(WelcomeError::Generation));
                        assert_eq!(raised.install(), Ok(()));
                        // Once: neither other values nor the same again.
                        assert_eq!(tightened.install(), Err(tightened));
                        assert_eq!(raised.install(), Err(raised));
                        assert_eq!(RunnerLayoutLimits::current(), raised);
                        // Beyond the defaults, up to the installed bounds.
                        assert_eq!(claim(&feed(1025, 65_536)), Claim::FileSizes);
                        assert_eq!(claim(&feed(4096, 65_536)), Claim::FileSizes);
                        assert_eq!(claim(&feed(4097, 65_536)), Claim::LocalLimits);
                        assert_eq!(claim(&feed(16, 1 << 30)), Claim::FileSizes);
                        assert_eq!(claim(&feed(64, 1 << 30)), Claim::LocalLimits);
                    }
                    Some("tightened") => {
                        assert_eq!(tightened.install(), Ok(()));
                        assert_eq!(RunnerLayoutLimits::current(), tightened);
                        // Both pass the defaults: one ring more, and the
                        // same four rings in 20 MiB of V.
                        assert_eq!(claim(&feed(5, 65_536)), Claim::LocalLimits);
                        assert_eq!(claim(&feed(4, 4 << 20)), Claim::LocalLimits);
                    }
                    Some("read") => {
                        // The getter fixes the defaults.
                        assert_eq!(RunnerLayoutLimits::current(), defaults);
                        assert_eq!(raised.install(), Err(raised));
                        assert_eq!(RunnerLayoutLimits::current(), defaults);
                        assert_eq!(claim(&feed(1025, 65_536)), Claim::LocalLimits);
                    }
                    Some("validated") => {
                        // So does a validation, also one that fails on
                        // something else than the limits.
                        let mut other_version = welcome(&SMALL);
                        other_version.layout_version = 2;
                        assert_eq!(
                            other_version.validate(),
                            Err(WelcomeError::Layout(LayoutError::Version))
                        );
                        assert_eq!(raised.install(), Err(raised));
                        assert_eq!(RunnerLayoutLimits::current(), defaults);
                        assert_eq!(claim(&feed(1025, 65_536)), Claim::LocalLimits);
                    }
                    other => panic!("unknown case {other:?}"),
                }
                // The real files are within the limits of every case.
                assert_eq!(claim(&SMALL), Claim::Attached);
                std::process::exit(CHILD_DONE);
            }
            for mode in ["raised", "tightened", "read", "validated"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "control::tests::local_limits::\
                         limits_are_fixed_at_startup_and_govern_validate_and_attach",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(CHILD_ENV, mode)
                    .output()
                    .unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(CHILD_DONE),
                    "{mode}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }

    /// A golden frame restated for another protocol version, with `extra`
    /// bytes of `fill` appended to its payload and its header to match.
    /// `version_at` is the frame offset of the version field.
    fn restated(
        mut bytes: Vec<u8>,
        version_at: usize,
        version: u32,
        extra: usize,
        fill: u8,
    ) -> Vec<u8> {
        bytes[version_at..version_at + 4].copy_from_slice(&version.to_le_bytes());
        bytes.extend(std::iter::repeat_n(fill, extra));
        let total = bytes.len() as u32;
        bytes[..4].copy_from_slice(&total.to_le_bytes());
        bytes
    }

    fn hello_of(version: u32, extra: usize) -> Vec<u8> {
        restated(hello_bytes(), 16, version, extra, 0xC7)
    }

    fn welcome_of(version: u32, extra: usize) -> Vec<u8> {
        let base = if version_major(version) == PROTOCOL_MAJOR
            && version_minor(version) >= MINOR_DESHRED_RING
        {
            welcome_bytes()
        } else {
            welcome_bytes_v1_3()
        };
        restated(base, 212, version, extra, 0xC7)
    }

    fn v(major: u16, minor: u16) -> u32 {
        (u32::from(major) << 16) | u32::from(minor)
    }

    /// Design 28.7, the validator's side: the Hello of an older runner, of
    /// one of this minor and of a newer one that appended fields, and what
    /// each session runs at.
    #[test]
    fn a_hello_of_an_older_or_newer_runner_is_read_by_the_growth_rule() {
        let parse = |bytes: &[u8]| match Frame::parse(bytes) {
            Ok(Frame::Hello(hello)) => Ok(hello),
            Ok(other) => panic!("not a Hello: {other:?}"),
            Err(error) => Err(error),
        };
        // Older: protocol 1.0. Its layout is known exactly; the session
        // runs at 1.0, which has no ModuleInfo.
        let older = parse(&hello_of(v(1, 0), 0)).unwrap();
        assert_eq!(older.check(), Ok(0));
        assert!(FrameKind::ModuleInfo.since_minor() > 0);
        // Newer: any later minor, with and without appended fields, which
        // are not looked at (0xC7 is no padding). The session runs at this
        // build's minor.
        for minor in [7, 8, 0x7FFF, u16::MAX] {
            for extra in [0, 8, 16, 232] {
                let hello = parse(&hello_of(v(1, minor), extra)).unwrap();
                assert_eq!(hello.check(), Ok(PROTOCOL_MINOR), "1.{minor} + {extra}");
                // The fields this build knows are where they were.
                assert_eq!(
                    (hello.magic, hello.pid, hello.flags),
                    (MAGIC, 0x1234_5678, 0)
                );
            }
            // Above the cap, and not a whole number of 8-byte fields: the
            // header refuses before a byte of the payload is read.
            for extra in [240, 1, 4, 7, 12] {
                assert_eq!(
                    parse(&hello_of(v(1, minor), extra)),
                    Err(ControlError::Length),
                    "1.{minor} + {extra}"
                );
            }
        }
        // A runner that states a minor this build knows has no field this
        // build does not know.
        for minor in [0, 1, 2, 3, 4, 5, 6] {
            assert_eq!(Hello::payload_len_of(minor), Some(24));
            for extra in [8, 16, 232] {
                assert_eq!(
                    parse(&hello_of(v(1, minor), extra)),
                    Err(ControlError::Body(WireError::TrailingBytes)),
                    "1.{minor} + {extra}"
                );
            }
        }
        assert_eq!(Hello::payload_len_of(7), None);
        // Another major is read as far as every major goes and then refused
        // by its version, never by a length.
        for (version, extra) in [(v(2, 0), 0), (v(2, 0), 16), (v(0, 1), 8), (v(9, 9), 232)] {
            let hello = parse(&hello_of(version, extra)).unwrap();
            assert_eq!(hello.check(), Err(HelloError::Major));
        }
        assert_eq!(negotiated_minor(v(1, 0)), Some(0));
        assert_eq!(negotiated_minor(v(1, 1)), Some(1));
        assert_eq!(negotiated_minor(v(1, 2)), Some(2));
        assert_eq!(negotiated_minor(v(1, 3)), Some(3));
        assert_eq!(negotiated_minor(v(1, 4)), Some(4));
        assert_eq!(negotiated_minor(v(1, 5)), Some(5));
        assert_eq!(negotiated_minor(v(1, 6)), Some(6));
        assert_eq!(negotiated_minor(v(1, 500)), Some(6));
        assert_eq!(negotiated_minor(v(0, 1)), None);
        assert_eq!(negotiated_minor(v(2, 1)), None);
    }

    /// Design 28.7, the runner's side: the Welcome of an older validator,
    /// of one of this minor and of a newer one that appended fields.
    #[test]
    fn a_welcome_of_an_older_or_newer_validator_is_read_by_the_growth_rule() {
        let parse = |bytes: &[u8]| match Frame::parse(bytes) {
            Ok(Frame::Welcome(welcome)) => Ok(welcome),
            Ok(other) => panic!("not a Welcome: {other:?}"),
            Err(error) => Err(error),
        };
        // Older: the session runs at 1.0 and the runner must not send
        // ModuleInfo.
        let older = parse(&welcome_of(v(1, 0), 0)).unwrap();
        assert_eq!(older.validate(), Ok(layout()));
        assert_eq!(older.negotiated_minor(), Some(0));
        assert_eq!(older.deshred_ring_id, 0);
        // Newer, with and without appended fields.
        for minor in [7, 40, u16::MAX] {
            for extra in [0, 8, 64, 800] {
                let welcome = parse(&welcome_of(v(1, minor), extra)).unwrap();
                assert_eq!(welcome.validate(), Ok(layout()), "1.{minor} + {extra}");
                assert_eq!(welcome.negotiated_minor(), Some(PROTOCOL_MINOR));
                assert_eq!(welcome.generation, 0x0102_0304_0506_0708);
                assert_eq!(welcome.feed_version, crate::abi::FEED_VERSION_1_0);
                assert_eq!(welcome.limits(), Limits::default());
            }
            for extra in [808, 1, 4, 7] {
                assert_eq!(
                    parse(&welcome_of(v(1, minor), extra)),
                    Err(ControlError::Length),
                    "1.{minor} + {extra}"
                );
            }
            // A later minor cannot shrink below 1.4/1.5/1.6's 224-byte layout.
            let short = restated(welcome_bytes_v1_3(), 212, v(1, minor), 0, 0);
            assert_eq!(
                parse(&short),
                Err(ControlError::Body(WireError::Truncated)),
                "1.{minor} short"
            );
        }
        for minor in [0, 1, 2, 3] {
            assert_eq!(Welcome::payload_len_of(minor), Some(216));
            for extra in [8, 808] {
                assert_eq!(
                    parse(&welcome_of(v(1, minor), extra)),
                    Err(ControlError::Body(WireError::TrailingBytes)),
                );
            }
        }
        for minor in [4, 5, 6] {
            assert_eq!(Welcome::payload_len_of(minor), Some(224));
            for extra in [8, 800] {
                assert_eq!(
                    parse(&welcome_of(v(1, minor), extra)),
                    Err(ControlError::Body(WireError::TrailingBytes)),
                );
            }
        }
        // A 1.4, 1.5, or 1.6 Welcome with only 216 payload bytes is truncated.
        for minor in [4, 5, 6] {
            let short = restated(welcome_bytes_v1_3(), 212, v(1, minor), 0, 0);
            assert_eq!(
                parse(&short),
                Err(ControlError::Body(WireError::Truncated)),
                "1.{minor} short"
            );
        }
        // Another major: decoded, and refused by validation before anything
        // else of it is believed.
        for (version, extra) in [(v(2, 0), 0), (v(2, 3), 64), (v(0, 1), 0), (1, 0)] {
            let welcome = parse(&welcome_of(version, extra)).unwrap();
            assert_eq!(welcome.negotiated_minor(), None);
            assert_eq!(welcome.validate(), Err(WelcomeError::ProtocolMajor));
        }
        // The feed version is the validator's statement: a later minor of
        // the same major is accepted as it is, another major is not.
        for (feed, verdict) in [
            (v(1, 0), Ok(layout())),
            (v(1, 1), Ok(layout())),
            (v(1, 900), Ok(layout())),
            (v(2, 0), Err(WelcomeError::FeedMajor)),
            (v(0, 0), Err(WelcomeError::FeedMajor)),
            (0, Err(WelcomeError::FeedMajor)),
        ] {
            let mut bytes = welcome_bytes();
            bytes[216..220].copy_from_slice(&feed.to_le_bytes());
            let welcome = parse(&bytes).unwrap();
            assert_eq!(welcome.feed_version, feed);
            assert_eq!(welcome.validate(), verdict, "feed {feed:#x}");
        }
    }

    /// Design 28.7 rules 2 and 3: an unknown kind is skipped only by a
    /// runner in a live session, only with the optional bit and only up to
    /// its cap; the validator's reading refuses every unknown kind.
    #[test]
    fn only_an_optional_notice_is_skipped_and_only_by_the_runner() {
        let optional = OPTIONAL_KIND_BIT | 0x21;
        for payload in [0usize, 1, 8, 100, MAX_OPTIONAL_PAYLOAD_BYTES] {
            let bytes = header(payload as u32 + 8, optional);
            assert_eq!(
                parse_any_header(&bytes),
                Ok(AnyHead::Skip {
                    kind: optional,
                    payload_len: payload
                })
            );
            assert_eq!(parse_header(&bytes), Err(ControlError::UnknownKind));
        }
        assert_eq!(
            parse_any_header(&header(MAX_OPTIONAL_PAYLOAD_BYTES as u32 + 9, optional)),
            Err(ControlError::Length)
        );
        assert_eq!(
            parse_any_header(&header(MAX_FRAME_BYTES + 1, optional)),
            Err(ControlError::Oversize)
        );
        assert_eq!(
            parse_any_header(&header(7, optional)),
            Err(ControlError::Length)
        );
        // Without the bit an unknown kind is a fault for both readers.
        for kind in [0, 8, 9, 0x7FFF_FFFF] {
            assert_eq!(
                parse_any_header(&header(16, kind)),
                Err(ControlError::UnknownKind)
            );
        }
        // A known kind is read exactly as `parse_header` reads it.
        for (_, bytes) in golden() {
            let head: [u8; 8] = bytes[..8].try_into().unwrap();
            assert_eq!(
                parse_any_header(&head),
                parse_header(&head).map(AnyHead::Known)
            );
        }
        assert_eq!(parse_any_header(&header(17, 3)), Err(ControlError::Length));
        // No assigned kind has the optional bit.
        for kind in 1..=7u32 {
            assert_eq!(FrameKind::from_wire(kind | OPTIONAL_KIND_BIT), None);
        }
    }

    /// Protocol 1.3: the last four bytes of Welcome are the shred
    /// version. A validator writes it only to a runner whose minor has it;
    /// a runner reads 0 from an older validator and refuses a value from a
    /// validator whose minor does not have the field.
    #[test]
    fn the_shred_version_is_stated_from_1_3_and_zero_before() {
        assert_eq!(MINOR_SHRED_VERSION, 3);
        assert_eq!(WELCOME_V1_0_BYTES, 216);
        assert_eq!(Welcome::SIZE, 224);
        assert_eq!(welcome().shred_version, 0);
        let parse = |bytes: &[u8]| match Frame::parse(bytes) {
            Ok(Frame::Welcome(welcome)) => Ok(welcome),
            Ok(other) => panic!("not a Welcome: {other:?}"),
            Err(error) => Err(error),
        };
        let frame = |welcome: &Welcome| {
            let mut bytes = vec![0u8; Welcome::FRAME_BYTES];
            let n = welcome.encode_frame(&mut bytes).unwrap();
            bytes.truncate(n);
            bytes
        };
        // To a runner of 1.3 or later: stated at offset 212 of payload.
        for minor in [3, 4, u16::MAX] {
            let stated = welcome().with_shred_version(0xBEEF, minor);
            assert_eq!(stated.shred_version, 0xBEEF);
            let bytes = frame(&stated);
            assert_eq!(bytes[8 + 212..8 + 216], 0xBEEFu32.to_le_bytes());
            assert_eq!(bytes[..8 + 212], welcome_bytes()[..8 + 212]);
            let read = parse(&bytes).unwrap();
            assert_eq!(read.shred_version, 0xBEEF);
            assert_eq!(read.validate(), Ok(layout()));
        }
        // To a runner below 1.3: the bytes it knows as reserved stay zero.
        for minor in [0, 1, 2] {
            let stated = welcome().with_shred_version(0xBEEF, minor);
            assert_eq!(stated.shred_version, 0);
            assert_eq!(frame(&stated), welcome_bytes());
        }
        // From a validator below 1.3 the bytes are reserved: zero is read
        // as "not stated", anything else is refused as padding.
        for minor in [0, 1, 2] {
            let older = parse(&welcome_of(v(1, minor), 0)).unwrap();
            assert_eq!(older.shred_version, 0);
            let mut bytes = welcome_of(v(1, minor), 0);
            bytes[8 + 212] = 1;
            assert_eq!(
                parse(&bytes),
                Err(ControlError::Body(WireError::NonZeroPadding)),
                "1.{minor}"
            );
        }
        // From a later validator the field is where 1.3 put it.
        let mut bytes = welcome_of(v(1, 9), 16);
        bytes[8 + 212..8 + 216].copy_from_slice(&0x1234u32.to_le_bytes());
        assert_eq!(parse(&bytes).unwrap().shred_version, 0x1234);
    }

    /// Bidirectional protocol 1.3 <-> 1.4 compatibility for `Welcome.deshred_ring_id`.
    #[test]
    fn protocol_1_3_and_1_4_are_bidirectionally_compatible() {
        assert_eq!(MINOR_DESHRED_RING, 4);
        assert_eq!(Welcome::payload_len_of(3), Some(216));
        assert_eq!(Welcome::payload_len_of(4), Some(224));
        assert_eq!(Welcome::payload_len_of(5), Some(224));
        assert_eq!(Welcome::payload_len_of(6), Some(224));
        assert_eq!(Welcome::payload_len_of(7), None);

        // Direction 1: 1.4 runner talking to a 1.3 validator.
        // 1.3 validator sends 216-byte Welcome with protocol_version = 1.3 and shred_version.
        let mut v13_welcome = welcome_bytes_v1_3();
        v13_welcome[8 + 212..8 + 216].copy_from_slice(&0xCAFEu32.to_le_bytes());
        let head = parse_header(v13_welcome[..8].try_into().unwrap()).unwrap();
        assert_eq!(head.kind(), FrameKind::Welcome);
        assert_eq!(head.payload_len(), 216);
        let Frame::Welcome(decoded_from_13) = Frame::parse(&v13_welcome).unwrap() else {
            panic!("not a Welcome");
        };
        assert_eq!(decoded_from_13.negotiated_minor(), Some(3));
        assert_eq!(decoded_from_13.shred_version, 0xCAFE);
        assert_eq!(decoded_from_13.deshred_ring_id, 0);
        assert_eq!(decoded_from_13.validate(), Ok(layout()));
        // Re-encoding a 1.3 Welcome preserves its canonical 216-byte payload.
        let mut reencoded = [0u8; Welcome::FRAME_BYTES];
        let n = decoded_from_13.encode_frame(&mut reencoded).unwrap();
        assert_eq!(n, 8 + 216);
        assert_eq!(&reencoded[..n], &v13_welcome);

        // Direction 2: 1.4 validator talking to a 1.3 runner.
        // 1.3 runner sends Hello(1.3); 1.4 validator negotiates minor 3 and sends its 1.4 Welcome.
        let hello_13 = hello_of(v(1, 3), 0);
        let Frame::Hello(parsed_hello) = Frame::parse(&hello_13).unwrap() else {
            panic!("not a Hello");
        };
        let negotiated = parsed_hello.check().unwrap();
        assert_eq!(negotiated, 3);
        let w_for_13 = welcome()
            .with_shred_version(0xBEEF, negotiated)
            .with_deshred_ring_id(4, negotiated);
        assert_eq!(w_for_13.shred_version, 0xBEEF);
        assert_eq!(w_for_13.deshred_ring_id, 0);
        let mut wire_14 = [0u8; Welcome::FRAME_BYTES];
        let len_14 = w_for_13.encode_frame(&mut wire_14).unwrap();
        assert_eq!(len_14, 8 + 224);
        // Simulate a strict 1.3 runner reading this 1.4 Welcome:
        // header payload_len = 224 = 216 + 8 (valid multiple of 8 <= 1024),
        // stated minor = 4 > 3 so trailing 8 bytes are ignored and first 216 bytes decode identically.
        let head_14 = parse_header(wire_14[..8].try_into().unwrap()).unwrap();
        assert_eq!(head_14.payload_len(), 224);
        let mut as_13 = wire_14[..8 + 216].to_vec();
        as_13[..4].copy_from_slice(&224u32.to_le_bytes());
        as_13[8 + 204..8 + 208].copy_from_slice(&v(1, 3).to_le_bytes());
        let Frame::Welcome(prefix_13) = Frame::parse(&as_13).unwrap() else {
            panic!("not a Welcome");
        };
        assert_eq!(prefix_13.shred_version, 0xBEEF);
        assert_eq!(prefix_13.validate(), Ok(layout()));

        // Direction 3: 1.4 validator talking to a 1.4 runner carries deshred_ring_id.
        let mut w_for_14 = welcome()
            .with_shred_version(0xBEEF, 4)
            .with_deshred_ring_id(4, 4);
        w_for_14.protocol_version = v(1, 4);
        assert_eq!(w_for_14.deshred_ring_id, 4);
        let mut wire_14_full = [0u8; Welcome::FRAME_BYTES];
        let n = w_for_14.encode_frame(&mut wire_14_full).unwrap();
        assert_eq!(n, 8 + 224);
        assert_eq!(&wire_14_full[8 + 216..8 + 220], &4u32.to_le_bytes());
        assert_eq!(&wire_14_full[8 + 220..8 + 224], &[0u8; 4]);
        let Frame::Welcome(decoded_14) = Frame::parse(&wire_14_full).unwrap() else {
            panic!("not a Welcome");
        };
        assert_eq!(decoded_14.negotiated_minor(), Some(4));
        assert_eq!(decoded_14.shred_version, 0xBEEF);
        assert_eq!(decoded_14.deshred_ring_id, 4);
        assert_eq!(decoded_14.capabilities, 0);
        assert!(!decoded_14.inject_enabled());
        assert_eq!(decoded_14.validate(), Ok(layout()));

        // Non-zero deshred_ring_id in a <1.4 struct is refused on encode.
        let mut bad_13 = decoded_from_13;
        bad_13.deshred_ring_id = 4;
        assert_eq!(
            bad_13.encode_frame(&mut wire_14_full),
            Err(WireError::NonZeroPadding)
        );
    }

    /// Bidirectional protocol 1.4 <-> 1.5 compatibility for `Welcome.capabilities`.
    #[test]
    fn protocol_1_4_and_1_5_are_bidirectionally_compatible() {
        assert_eq!(MINOR_CAPABILITIES, 5);
        assert_eq!(WELCOME_CAP_INJECT, 1 << 0);
        assert_eq!(Welcome::SIZE, 224);

        // Direction 1: 1.5 validator (with --mev-inject enabled) talking to a 1.4 runner.
        // Negotiated minor is 4 < 5, so `capabilities` MUST be written as 0 so 1.4's
        // `_deshred_pad: Pad<4>` zero check passes.
        let hello_14 = hello_of(v(1, 4), 0);
        let Frame::Hello(parsed_hello_14) = Frame::parse(&hello_14).unwrap() else {
            panic!("not a Hello");
        };
        let negotiated_14 = parsed_hello_14.check().unwrap();
        assert_eq!(negotiated_14, 4);
        let w_for_14 = welcome()
            .with_shred_version(0xBEEF, negotiated_14)
            .with_deshred_ring_id(4, negotiated_14)
            .with_inject_enabled(true, negotiated_14);
        assert_eq!(w_for_14.deshred_ring_id, 4);
        assert_eq!(w_for_14.capabilities, 0);
        assert!(!w_for_14.inject_enabled());
        let mut wire = [0u8; Welcome::FRAME_BYTES];
        let n = w_for_14.encode_frame(&mut wire).unwrap();
        assert_eq!(n, 8 + 224);
        assert_eq!(&wire[8 + 220..8 + 224], &[0u8; 4]);

        // Direction 2: 1.5 validator talking to a <= 1.3 runner still sends 0 in
        // capabilities, and a <= 1.3 validator's 216 B Welcome decodes with capabilities = 0.
        let w_for_13 = welcome()
            .with_shred_version(0xBEEF, 3)
            .with_deshred_ring_id(4, 3)
            .with_inject_enabled(true, 3);
        assert_eq!(w_for_13.deshred_ring_id, 0);
        assert_eq!(w_for_13.capabilities, 0);
        let Frame::Welcome(from_13) = Frame::parse(&welcome_bytes_v1_3()).unwrap() else {
            panic!("not a Welcome");
        };
        assert_eq!(from_13.capabilities, 0);
        assert!(!from_13.inject_enabled());

        // Direction 3: 1.5 runner talking to a 1.4 validator (`_deshred_pad == 0`).
        let mut v14_welcome = welcome_bytes_v1_4();
        v14_welcome[8 + 216..8 + 220].copy_from_slice(&4u32.to_le_bytes());
        let Frame::Welcome(from_14) = Frame::parse(&v14_welcome).unwrap() else {
            panic!("not a Welcome");
        };
        assert_eq!(from_14.negotiated_minor(), Some(4));
        assert_eq!(from_14.deshred_ring_id, 4);
        assert_eq!(from_14.capabilities, 0);
        assert!(!from_14.inject_enabled());
        assert_eq!(from_14.validate(), Ok(layout()));

        // A 1.4 Welcome with non-zero bytes at offset 220..224 (even bit 0!) is rejected.
        let mut bad_14 = v14_welcome.clone();
        bad_14[8 + 220] = 1;
        assert_eq!(
            Frame::parse(&bad_14).unwrap_err(),
            ControlError::Body(WireError::NonZeroPadding)
        );
        let mut bad_14_struct = from_14;
        bad_14_struct.capabilities = WELCOME_CAP_INJECT;
        assert_eq!(
            bad_14_struct.encode_frame(&mut wire),
            Err(WireError::NonZeroPadding)
        );
        assert_eq!(bad_14_struct.validate(), Err(WelcomeError::Capabilities));

        // Direction 4: 1.5 validator talking to a 1.5+ runner advertises WELCOME_CAP_INJECT.
        for peer_minor in [5, 6, u16::MAX] {
            let w_on = welcome()
                .with_shred_version(0xBEEF, peer_minor)
                .with_deshred_ring_id(4, peer_minor)
                .with_inject_enabled(true, peer_minor);
            assert_eq!(w_on.capabilities, WELCOME_CAP_INJECT);
            assert!(w_on.inject_enabled());
            let n = w_on.encode_frame(&mut wire).unwrap();
            assert_eq!(n, 8 + 224);
            assert_eq!(&wire[8 + 220..8 + 224], &WELCOME_CAP_INJECT.to_le_bytes());
            let Frame::Welcome(decoded) = Frame::parse(&wire).unwrap() else {
                panic!("not a Welcome");
            };
            assert_eq!(decoded.capabilities, WELCOME_CAP_INJECT);
            assert!(decoded.inject_enabled());
            assert_eq!(decoded.validate(), Ok(layout()));
        }

        // Unknown reserved capability bits (2..31) are rejected on parse, encode, and validate.
        for bit in 2..32u32 {
            let unknown = 1u32 << bit;
            let mut bad_wire = welcome_bytes();
            bad_wire[8 + 220..8 + 224].copy_from_slice(&unknown.to_le_bytes());
            assert_eq!(
                Frame::parse(&bad_wire).unwrap_err(),
                ControlError::Body(WireError::NonZeroPadding),
                "bit {bit}"
            );
            let mut bad_struct = welcome().with_capabilities(unknown, 6);
            assert_eq!(
                bad_struct.encode_frame(&mut wire),
                Err(WireError::NonZeroPadding),
                "encode bit {bit}"
            );
            assert_eq!(
                bad_struct.validate(),
                Err(WelcomeError::Capabilities),
                "validate bit {bit}"
            );
            bad_struct.capabilities |= WELCOME_CAP_INJECT;
            assert_eq!(
                bad_struct.validate(),
                Err(WelcomeError::Capabilities),
                "validate combined bit {bit}"
            );
        }
    }

    /// Bidirectional protocol 1.5 <-> 1.6 compatibility for `WELCOME_CAP_GATE`.
    #[test]
    fn protocol_1_5_and_1_6_are_bidirectionally_compatible() {
        assert_eq!(MINOR_GATE, 6);
        assert_eq!(WELCOME_CAP_GATE, 1 << 1);
        assert_eq!(Welcome::SIZE, 224);

        let mut wire = [0u8; Welcome::FRAME_BYTES];

        // 1.6 validator talking to a 1.5 runner: negotiated minor is 5 < 6, so
        // WELCOME_CAP_GATE MUST stay 0 while WELCOME_CAP_INJECT is preserved.
        let w_for_15 = welcome()
            .with_shred_version(0xBEEF, 5)
            .with_deshred_ring_id(4, 5)
            .with_inject_enabled(true, 5)
            .with_gate_enabled(true, 5);
        assert_eq!(w_for_15.capabilities, WELCOME_CAP_INJECT);
        assert!(w_for_15.inject_enabled());
        assert!(!w_for_15.gate_enabled());
        let n = w_for_15.encode_frame(&mut wire).unwrap();
        assert_eq!(n, 8 + 224);
        assert_eq!(&wire[8 + 220..8 + 224], &WELCOME_CAP_INJECT.to_le_bytes());

        // 1.6 runner receiving a 1.5 Welcome with WELCOME_CAP_INJECT only: valid, gate_enabled = false.
        let mut v15_welcome = welcome_bytes();
        v15_welcome[8 + 204..8 + 208].copy_from_slice(&v(1, 5).to_le_bytes());
        v15_welcome[8 + 220..8 + 224].copy_from_slice(&WELCOME_CAP_INJECT.to_le_bytes());
        let Frame::Welcome(from_15) = Frame::parse(&v15_welcome).unwrap() else {
            panic!("not a Welcome");
        };
        assert_eq!(from_15.negotiated_minor(), Some(5));
        assert!(from_15.inject_enabled());
        assert!(!from_15.gate_enabled());
        assert_eq!(from_15.validate(), Ok(layout()));

        // A 1.5 Welcome setting WELCOME_CAP_GATE (bit 1) is rejected as non-zero reserved bit.
        let mut bad_15 = v15_welcome.clone();
        bad_15[8 + 220..8 + 224]
            .copy_from_slice(&(WELCOME_CAP_INJECT | WELCOME_CAP_GATE).to_le_bytes());
        assert_eq!(
            Frame::parse(&bad_15).unwrap_err(),
            ControlError::Body(WireError::NonZeroPadding)
        );
        let mut bad_15_struct = from_15;
        bad_15_struct.capabilities |= WELCOME_CAP_GATE;
        assert_eq!(bad_15_struct.validate(), Err(WelcomeError::Capabilities));

        // 1.6 validator talking to a 1.6+ runner advertises WELCOME_CAP_INJECT | WELCOME_CAP_GATE.
        for peer_minor in [6, 7, u16::MAX] {
            let w_both = welcome()
                .with_shred_version(0xBEEF, peer_minor)
                .with_deshred_ring_id(4, peer_minor)
                .with_inject_enabled(true, peer_minor)
                .with_gate_enabled(true, peer_minor);
            assert_eq!(w_both.capabilities, WELCOME_CAP_INJECT | WELCOME_CAP_GATE);
            assert!(w_both.inject_enabled());
            assert!(w_both.gate_enabled());
            let n = w_both.encode_frame(&mut wire).unwrap();
            assert_eq!(n, 8 + 224);
            let Frame::Welcome(decoded) = Frame::parse(&wire).unwrap() else {
                panic!("not a Welcome");
            };
            assert_eq!(decoded.capabilities, WELCOME_CAP_INJECT | WELCOME_CAP_GATE);
            assert!(decoded.inject_enabled());
            assert!(decoded.gate_enabled());
            assert_eq!(decoded.validate(), Ok(layout()));
        }

        // Inject ring kinds have a first minor.
        assert_eq!(inject_kind_since_minor(KIND_INJECT_REQUEST), Some(0));
        assert_eq!(inject_kind_since_minor(KIND_GATE_DECISION), Some(6));
        assert_eq!(inject_kind_since_minor(0), None);
        assert_eq!(inject_kind_since_minor(3), None);
    }

    /// The request kinds of the query ring per minor: both queries of 5.7
    /// since 1.0, `GetChangedAccounts` since 1.2, nothing else in any
    /// minor this build knows.
    #[test]
    fn query_kinds_have_a_first_minor() {
        assert_eq!(query_kind_since_minor(KIND_GET_ACCOUNTS), Some(0));
        assert_eq!(query_kind_since_minor(KIND_GET_BANKS), Some(0));
        assert_eq!(query_kind_since_minor(KIND_GET_CHANGED_ACCOUNTS), Some(2));
        assert_eq!(MINOR_GET_CHANGED_ACCOUNTS, 2);
        for kind in [0, 4, 5, 0xFFFF] {
            assert_eq!(query_kind_since_minor(kind), None);
        }
    }

    #[test]
    fn module_info_is_cut_to_64_bytes_and_checked_both_ways() {
        let long = [b'n'; 100];
        let info = ModuleInfo::new(3, &long, b"");
        assert_eq!((info.name_len, info.version_len), (64, 0));
        assert_eq!(info.name_bytes(), Some(&long[..64]));
        assert_eq!(info.version_bytes(), Some(&b""[..]));
        // Bytes that are no text are carried as they are: the validator
        // sanitises, not the codec.
        let raw = ModuleInfo::new(3, &[0xFF, 0, b'\n'], &[0x80]);
        let mut out = [0xEEu8; ModuleInfo::FRAME_BYTES];
        assert_eq!(raw.encode_frame(&mut out), Ok(152));
        let Frame::ModuleInfo(back) = Frame::parse(&out).unwrap() else {
            panic!("not a ModuleInfo");
        };
        assert_eq!(back, raw);
        assert_eq!(back.name_bytes(), Some(&[0xFF, 0, b'\n'][..]));

        let good = module_info_bytes();
        // A length above the field.
        for (at, len) in [(16, 65u8), (16, 255), (17, 65), (17, 200)] {
            let mut bytes = good.clone();
            bytes[at] = len;
            assert_eq!(
                Frame::parse(&bytes).unwrap_err(),
                ControlError::Body(WireError::Length)
            );
        }
        // A byte after a text, and the reserved bytes.
        for at in [24 + 11, 24 + 63, 88 + 5, 88 + 63, 18, 23] {
            let mut bytes = good.clone();
            bytes[at] = 1;
            assert_eq!(
                Frame::parse(&bytes).unwrap_err(),
                ControlError::Body(WireError::NonZeroPadding),
                "byte {at}"
            );
        }
        // A shorter length than the text makes the rest stray bytes.
        let mut bytes = good.clone();
        bytes[16] = 10;
        assert_eq!(
            Frame::parse(&bytes).unwrap_err(),
            ControlError::Body(WireError::NonZeroPadding)
        );
        // And none of it can be sent.
        let mut bad = ModuleInfo::new(1, b"a", b"b");
        bad.name_len = 65;
        let mut out = [0xEEu8; ModuleInfo::FRAME_BYTES];
        assert_eq!(bad.encode_frame(&mut out), Err(WireError::Length));
        assert_eq!(bad.encode(&mut out), Err(WireError::Length));
        let mut bad = ModuleInfo::new(1, b"a", b"b");
        bad.version[9] = 1;
        assert_eq!(bad.encode_frame(&mut out), Err(WireError::NonZeroPadding));
        assert_eq!(bad.name_bytes(), Some(&b"a"[..]));
        assert_eq!(bad.version_bytes(), None);
        assert!(out.iter().all(|byte| *byte == 0xEE));
    }

    fn arbitrary_frame_bytes() -> impl Strategy<Value = Vec<u8>> {
        let mutated = (
            0..7usize,
            proptest::collection::vec((any::<u16>(), any::<u8>()), 0..4),
        )
            .prop_map(|(which, edits)| {
                let mut bytes = golden().swap_remove(which).1;
                for (at, value) in edits {
                    let at = at as usize % bytes.len();
                    bytes[at] = value;
                }
                bytes
            });
        let resized = (0..7usize, 0..400usize).prop_map(|(which, len)| {
            let mut bytes = golden().swap_remove(which).1;
            bytes.resize(len, 0);
            bytes
        });
        let framed = (1..9u32, proptest::collection::vec(any::<u8>(), 0..300)).prop_map(
            |(kind, payload)| {
                let mut bytes = B::default().u32(payload.len() as u32 + 8).u32(kind).0;
                bytes.extend_from_slice(&payload);
                bytes
            },
        );
        prop_oneof![
            mutated,
            resized,
            framed,
            proptest::collection::vec(any::<u8>(), 0..300)
        ]
    }

    proptest! {
        /// Hostile bytes never panic, and whatever decodes re-encodes to
        /// exactly the same bytes: the encoding is canonical.
        #[test]
        fn hostile_frames_are_rejected_or_canonical(bytes in arbitrary_frame_bytes()) {
            if let Ok(frame) = Frame::parse(&bytes) {
                let head = parse_header(bytes[..8].try_into().unwrap()).unwrap();
                prop_assert_eq!(head.kind(), frame.kind());
                prop_assert_eq!(head.payload_len(), bytes.len() - 8);
                // An accepted frame has exactly one length.
                prop_assert!(Frame::parse(&bytes[..bytes.len() - 1]).is_err());
                let mut longer = bytes.clone();
                longer.push(0);
                prop_assert!(Frame::parse(&longer).is_err());
                // Only a Hello or Welcome of a version this build does not
                // know may carry bytes it does not interpret (28.7).
                let stated = match &frame {
                    Frame::Hello(hello) => Some(hello.protocol_version),
                    Frame::Welcome(welcome) => Some(welcome.protocol_version),
                    _ => None,
                };
                let grown = stated.is_some_and(|version| {
                    version_major(version) != PROTOCOL_MAJOR
                        || version_minor(version) > PROTOCOL_MINOR
                });
                let mut out = vec![0xEEu8; bytes.len()];
                if grown {
                    // What this build knows of it is canonical.
                    let n = frame.encode(&mut out).unwrap();
                    prop_assert!(n <= bytes.len());
                    prop_assert_eq!(&out[8..n], &bytes[8..n]);
                } else {
                    prop_assert_eq!(frame.encode(&mut out), Ok(bytes.len()));
                    prop_assert_eq!(&out, &bytes);
                }
            }
        }

        /// Whatever eight bytes a peer sends, an accepted header announces
        /// a payload within the bounds of its kind and of the frame cap.
        #[test]
        fn accepted_headers_are_bounded(total in any::<u32>(), kind in any::<u32>()) {
            if let Ok(head) = parse_header(&header(total, kind)) {
                let (min, max) = head.kind().payload_bounds();
                prop_assert!(total <= MAX_FRAME_BYTES);
                prop_assert_eq!(head.payload_len(), total as usize - 8);
                prop_assert!(head.payload_len() >= min && head.payload_len() <= max);
                prop_assert!(max <= MAX_SUBSCRIBE_PAYLOAD_BYTES);
                prop_assert_eq!(head.kind().to_wire(), kind);
            }
        }

        #[test]
        fn subscribe_round_trips(
            generation in any::<u64>(),
            sub_version in any::<u64>(),
            flags in any::<u32>(),
            max_account_bytes in any::<u32>(),
            owners in proptest::collection::vec(any::<[u8; 32]>(), 0..8),
            accounts in proptest::collection::vec(any::<[u8; 32]>(), 0..40),
        ) {
            let header = SubscribeHeader {
                sub_version,
                flags,
                max_account_bytes,
                num_owner_programs: 0,
                num_accounts: 0,
            };
            let total = subscribe_frame_len(owners.len(), accounts.len()).unwrap();
            let mut out = vec![0xEEu8; total];
            if header.deshred_all() && !header.want_deshred() {
                prop_assert_eq!(
                    encode_subscribe_frame(&mut out, generation, &header, &owners, &accounts),
                    Err(WireError::Flags)
                );
                return Ok(());
            }
            prop_assert_eq!(
                encode_subscribe_frame(&mut out, generation, &header, &owners, &accounts),
                Ok(total)
            );
            let Frame::Subscribe(frame) = Frame::parse(&out).unwrap() else {
                panic!("not a Subscribe");
            };
            prop_assert_eq!(frame.generation, generation);
            prop_assert_eq!(frame.body.header.sub_version, sub_version);
            prop_assert_eq!(frame.body.header.flags, flags);
            prop_assert_eq!(frame.body.header.max_account_bytes, max_account_bytes);
            let got: Vec<[u8; 32]> = frame.body.owner_programs.iter().copied().collect();
            prop_assert_eq!(got, owners);
            let got: Vec<[u8; 32]> = frame.body.accounts.iter().copied().collect();
            prop_assert_eq!(got, accounts);
            // The same body through the ABI path gives the same frame.
            let mut again = vec![0u8; total];
            prop_assert_eq!(
                encode_subscribe_frame_from_body(&mut again, generation, frame.body_bytes),
                Ok(total)
            );
            prop_assert_eq!(again, out);
        }
    }
}
