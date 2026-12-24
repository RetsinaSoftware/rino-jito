//! One attached runner as the validator sees it: its region R (mapped
//! read-only), the tail slots of the validator's rings, the runner's control
//! words, the current filter and the deferred-wake state.
//!
//! A `Session` is only ever dropped on the `mevSession` thread, which keeps
//! a replaced or detached session on its retire list until it is the sole
//! owner. Dropping it releases its references to R, which that thread then
//! unmaps. A session still held when the shutdown deadline passes is never
//! dropped: it and its R are left to process exit (design 25.7). Publishers
//! hold a session only through an `arc_swap` guard for the duration of one
//! tap; nothing that owns R is stored in a ring slot, and the only
//! thread-local owner is `mevSession`'s record of the R it created.

use {
    crate::{detach::BudgetRequests, epoch::Ledger, filter::Filter},
    arc_swap::ArcSwap,
    mev_api::{
        control::{MODULE_TEXT_BYTES, ModuleInfo},
        park::DeferredWake,
        shm::{
            InjectConsumer, QueryRequestConsumer, SessionAdmission, SessionControl, SessionRefusal,
            SessionRegion, SessionRingTail, ShmError, ValidatorRegion,
        },
    },
    std::sync::{Arc, Mutex, OnceLock, atomic::AtomicBool},
};

/// What the runner said its module calls itself (`ModuleInfo`, design
/// 28.7), as the validator shows it: each text at most 64 bytes of
/// printable ASCII. The runner's bytes are not trusted: they are cut and
/// sanitised here again, whatever the runner did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModuleIdentity {
    pub name: String,
    pub version: String,
}

/// `raw` cut to 64 bytes with every byte outside printable ASCII
/// (0x20 to 0x7E) replaced by `?`. `None` if there is no memory for it.
fn sanitised(raw: &[u8]) -> Option<String> {
    let raw = raw.get(..MODULE_TEXT_BYTES).unwrap_or(raw);
    let mut text = String::new();
    text.try_reserve_exact(raw.len()).ok()?;
    for byte in raw {
        let shown = if byte.is_ascii_graphic() || *byte == b' ' {
            char::from(*byte)
        } else {
            '?'
        };
        text.push(shown);
    }
    Some(text)
}

impl ModuleIdentity {
    /// The identity a decoded frame states. `None` if a text of the frame
    /// is not well-formed (the codec refuses those) or there is no memory.
    pub(crate) fn from_frame(frame: &ModuleInfo) -> Option<Self> {
        Some(Self {
            name: sanitised(frame.name_bytes()?)?,
            version: sanitised(frame.version_bytes()?)?,
        })
    }
}

pub(crate) struct Session {
    pub generation: u64,
    /// The control protocol minor this session runs at: the lower of the
    /// runner's and this build's (design 28.7). What the runner may send,
    /// on the socket and on its request rings, is what this minor has.
    pub protocol_minor: u16,
    /// The module's name and version, once the runner has sent them. Set at
    /// most once, by `mevSession`; read by status calls that pinned this
    /// session.
    pub module: OnceLock<ModuleIdentity>,
    /// Indexed by ring id, `0..=K`: the feed rings, then the query-response
    /// ring.
    tails: Vec<SessionRingTail>,
    /// The runner's query-request ring in R. Only `mevQuery` takes this
    /// lock, for one poll at a time; no publisher touches it.
    pub(crate) query_requests: Mutex<QueryRequestConsumer>,
    /// `mevQuery` found the query-request ring or a request on it broken:
    /// the session thread ends this session as a protocol fault.
    pub(crate) query_fault: AtomicBool,
    /// The runner's inject ring in R. Only `mevInject` takes this lock, for
    /// one poll at a time; no publisher touches it.
    pub(crate) inject_requests: Mutex<InjectConsumer>,
    /// `mevInject` found the inject ring broken or exceeded the bad-request
    /// threshold (> 64 rejects with codes 1, 2 or 10 within 1 s): the session
    /// thread ends this session as a protocol fault.
    pub(crate) inject_fault: AtomicBool,
    pub control: SessionControl,
    pub filter: ArcSwap<Filter>,
    /// The feed direction's wake state (design 20): deferred wakes and the
    /// zero-waiter accounting of this session, shared by every producer and
    /// `mevStatus`. WP1 does all the accounting.
    pub wake: DeferredWake,
    /// errno of the best-effort `mlock` of R, if it failed.
    pub mlock_errno: Option<i32>,
    /// References to the mapping of R that this object itself holds (its
    /// region and the handles above), as counted when it was built. Any
    /// more belong to someone else (design 25.7).
    pub mapping_refs: usize,
    /// The budget ledger of this generation, on a host with service windows
    /// (`crate::epoch`); `None` on a stock host. Independent of R: the
    /// registry holds it too and drops it on the service thread once this
    /// session is gone and the close that captures what remained has
    /// assessed it.
    ledger: Option<Arc<Ledger>>,
    /// The requests to end this session for a budget. Cold: written only by
    /// a post.
    pub(crate) budget: BudgetRequests,
    /// Owns the fd sent to the runner. Declared last: the handles above go
    /// first.
    pub region: SessionRegion,
}

impl Session {
    /// Creates and seals a fresh R for `generation` and binds every handle
    /// the feed and the query channel need. The inject ring is not touched.
    /// The session thread admits with [`Self::admit`]; this is for tests.
    #[cfg(test)]
    pub fn create(v: &ValidatorRegion, generation: u64) -> Result<Self, ShmError> {
        Self::bind(v, v.new_session(generation)?)
    }

    /// Creates and seals a fresh R for `generation` and binds every handle
    /// the feed and the query channel need, under the limit of design 23.2
    /// and as one admission
    /// (`ValidatorRegion::admit_session`): the calling thread's unreferenced
    /// R are retired, the count of sessions whose memory could not be
    /// released is compared with `max_unreleased`, and only below it is the
    /// session created, with no further reclaim in between. `charge` runs
    /// once the limit has let the admission through, before R is prepared
    /// (design 23.4), and not at all when the limit refuses. Returns how
    /// many R that reclaim retired, with the session or the refusal.
    pub fn admit(
        v: &ValidatorRegion,
        generation: u64,
        max_unreleased: u64,
        charge: impl FnOnce(),
    ) -> (usize, Result<Self, SessionRefusal>) {
        let SessionAdmission { reclaimed, outcome } =
            v.admit_session_with(generation, max_unreleased, charge);
        let session = outcome.and_then(|region| Self::bind(v, region).map_err(SessionRefusal::Shm));
        (reclaimed, session)
    }

    /// Binds every handle the feed and the query channel need to a fresh
    /// `region` of `v`.
    fn bind(v: &ValidatorRegion, region: SessionRegion) -> Result<Self, ShmError> {
        let generation = region.generation();
        let control = region.control()?;
        // The feed rings and, with id K, the query-response ring.
        let last_ring = v.layout().query_rsp_ring_id();
        let tail_count = usize::try_from(last_ring)
            .ok()
            .and_then(|last| last.checked_add(1))
            .ok_or(ShmError::AddressSpace)?;
        let mut tails = Vec::new();
        tails
            .try_reserve_exact(tail_count)
            .map_err(|_| ShmError::Alloc)?;
        for ring_id in 0..=last_ring {
            tails.push(region.ring_tail(ring_id)?);
        }
        let query_requests = Mutex::new(region.take_query_req_consumer()?);
        let inject_requests = Mutex::new(region.take_inject_consumer()?);
        // Every handle this session will ever hold exists now and nothing
        // else has one: all references but the creating thread's are its.
        let mapping_refs = region.mapping_refs().saturating_sub(1);
        Ok(Self {
            generation,
            protocol_minor: mev_api::control::PROTOCOL_MINOR,
            module: OnceLock::new(),
            tails,
            query_requests,
            query_fault: AtomicBool::new(false),
            inject_requests,
            inject_fault: AtomicBool::new(false),
            control,
            filter: ArcSwap::from_pointee(Filter::unsubscribed(v.limits().max_account_bytes)),
            wake: DeferredWake::for_feed(generation),
            mlock_errno: region.mlock_errno(),
            mapping_refs,
            ledger: None,
            budget: BudgetRequests::default(),
            region,
        })
    }

    /// This session at the protocol minor its Hello negotiated, before
    /// anyone can see it. One that is not told runs at this build's own.
    pub(crate) fn with_protocol_minor(mut self, minor: u16) -> Self {
        self.protocol_minor = minor;
        self
    }

    /// This session with its budget `ledger`, before anyone can see it.
    pub(crate) fn with_ledger(mut self, ledger: Arc<Ledger>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// The budget ledger, on a host with service windows.
    #[inline(always)]
    pub(crate) fn ledger(&self) -> Option<&Ledger> {
        self.ledger.as_deref()
    }

    pub fn tail(&self, ring_id: u32) -> Option<&SessionRingTail> {
        self.tails.get(usize::try_from(ring_id).ok()?)
    }

    /// The filter in force, as a counted reference.
    pub fn filter_full(&self) -> Arc<Filter> {
        self.filter.load_full()
    }
}
