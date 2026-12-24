//! State shared by the feed thread, the control thread and module threads.

use {
    crate::exit::Exit,
    mev_api::{
        abi::{InjectOrder, Refused},
        access::Load32,
        control::{
            FRAME_HEADER_BYTES, MAX_SUBSCRIBE_PAYLOAD_BYTES, encode_subscribe_frame_from_body,
            query_kind_since_minor,
        },
        layout::{KIND_GATE_DECISION, KIND_INJECT_REQUEST},
        park::WakeWord,
        ring::ProducerError,
        shm::{InboundProducer, RoU32, WakeCell},
        wire::{Framing, GateDecision, InjectRequestView, QueryRequest},
    },
    std::sync::{
        Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering},
    },
};

const NO_STOP: u8 = u8::MAX;
/// SIGTERM or SIGINT was taken and the Goodbye is on its way. Not a stop yet.
const CLEAN_PENDING: u8 = u8::MAX - 1;

/// What became of the subscriptions a module handed over, since the session
/// began. Every one is either refused and counted in `invalid`, or accepted
/// and counted in `queued`. Of the accepted ones
/// `queued = sent + replaced + open`, where `open` is at most 2: the one that
/// waits and the one being written. At the end of the session `open` is what
/// was accepted but never sent whole.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubscribeCounts {
    /// Accepted.
    pub queued: u64,
    /// Written to the socket whole.
    pub sent: u64,
    /// Accepted, but a newer one was accepted before it was sent.
    pub replaced: u64,
    /// Refused with -2: not a valid 5.5 body.
    pub invalid: u64,
}

#[derive(Debug, Default)]
struct Pending {
    frame: Option<Vec<u8>>,
    counts: SubscribeCounts,
}

/// The newest accepted subscription that was not sent yet, as a serialized
/// Subscribe frame for this session's generation (design 34.2). A
/// subscription replaces the whole filter, so an older unsent one has no
/// value: a newer valid one takes its place. Nothing is built, freed or
/// waited for under the lock.
pub struct PendingSubscription {
    generation: u64,
    pending: Mutex<Pending>,
}

impl PendingSubscription {
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            pending: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wraps the 5.5 body a module handed to `subscribe` into the frame for
    /// this generation and keeps it in place of an unsent older one. An
    /// invalid body changes nothing, and the validator never sees one. Of
    /// concurrent calls the one that takes the lock last is the newest.
    pub fn push(&self, body: &[u8]) -> Result<(), Refused> {
        let Some(frame) = self.frame(body) else {
            let mut pending = self.lock();
            pending.counts.invalid = pending.counts.invalid.saturating_add(1);
            return Err(Refused::Invalid);
        };
        let mut pending = self.lock();
        let replaced = pending.frame.replace(frame);
        pending.counts.queued = pending.counts.queued.saturating_add(1);
        if replaced.is_some() {
            pending.counts.replaced = pending.counts.replaced.saturating_add(1);
        }
        // Up to 2 MiB: freed after the lock.
        drop(pending);
        drop(replaced);
        Ok(())
    }

    fn frame(&self, body: &[u8]) -> Option<Vec<u8>> {
        let largest_body = MAX_SUBSCRIBE_PAYLOAD_BYTES.saturating_sub(8);
        if body.len() > largest_body {
            return None;
        }
        let mut frame = vec![
            0u8;
            body.len()
                .saturating_add(8)
                .saturating_add(FRAME_HEADER_BYTES)
        ];
        let len = encode_subscribe_frame_from_body(&mut frame, self.generation, body).ok()?;
        frame.truncate(len);
        Some(frame)
    }

    /// Takes the frame to send, if one waits.
    pub fn take(&self) -> Option<Vec<u8>> {
        self.lock().frame.take()
    }

    /// The frame of the last [`Self::take`] was written whole.
    pub fn mark_sent(&self) {
        let mut pending = self.lock();
        pending.counts.sent = pending.counts.sent.saturating_add(1);
    }

    /// All counts of one moment.
    pub fn counts(&self) -> SubscribeCounts {
        self.lock().counts
    }
}

/// What became of the requests a module handed to `query`, since the
/// session began.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryCounts {
    /// Written to the query-request ring.
    pub sent: u64,
    /// Refused with -1: the ring had no room, or the session has none.
    pub dropped: u64,
    /// Refused with -2: not a request of design 5.7, or not for this
    /// session's generation.
    pub invalid: u64,
    /// Refused with -4: a valid request of a kind that the session's
    /// protocol minor does not have. Not sent.
    pub unavailable: u64,
}

/// The module's end of the query-request ring of this session's R (design
/// 5.7). `query` may be called from any module thread, so the one producer
/// is behind a lock, held for one check and one copy into the ring.
pub struct QueryChannel {
    generation: u64,
    /// The protocol minor the session runs at (design 28.7). 0 until
    /// [`Self::set_protocol_minor`]: nothing newer is sent before the
    /// runner knows what the validator takes.
    protocol_minor: AtomicU16,
    inner: Mutex<(Option<InboundProducer>, QueryCounts)>,
}

impl QueryChannel {
    fn new(generation: u64) -> Self {
        Self {
            generation,
            protocol_minor: AtomicU16::new(0),
            inner: Mutex::new((None, QueryCounts::default())),
        }
    }

    fn lock(&self) -> MutexGuard<'_, (Option<InboundProducer>, QueryCounts)> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the channel its ring. Until then every request is dropped.
    pub fn open(&self, producer: InboundProducer) {
        self.lock().0 = Some(producer);
    }

    /// States the protocol minor the session runs at: the lower of the
    /// runner's and the validator's. Set once, before the module exists.
    pub fn set_protocol_minor(&self, minor: u16) {
        self.protocol_minor.store(minor, Ordering::Relaxed);
    }

    /// Whether the session's protocol minor has request `kind`.
    fn has_kind(&self, kind: u16) -> bool {
        query_kind_since_minor(kind)
            .is_some_and(|since| since <= self.protocol_minor.load(Ordering::Relaxed))
    }

    /// Writes one request to the ring. Only a request that the validator
    /// would take is written: it ends a session over anything else on this
    /// ring (design 28.7), and a module's mistake must not do that. A
    /// valid request of a kind that the session's protocol minor does not
    /// have is not written either, and is answered as unavailable.
    pub fn send(&self, kind: u16, request: &[u8]) -> Result<(), Refused> {
        let valid = QueryRequest::parse(kind, request, Framing::Exact)
            .is_ok_and(|request| request.generation() == self.generation);
        let mut inner = self.lock();
        let (producer, counts) = &mut *inner;
        if !valid {
            counts.invalid = counts.invalid.saturating_add(1);
            return Err(Refused::Invalid);
        }
        if !self.has_kind(kind) {
            counts.unavailable = counts.unavailable.saturating_add(1);
            return Err(Refused::Unavailable);
        }
        match producer.as_mut().map(|ring| ring.publish(kind, 0, request)) {
            Some(Ok(_)) => {
                counts.sent = counts.sent.saturating_add(1);
                Ok(())
            }
            // A valid request is at most the ring's record limit, so
            // anything else here is a full ring as far as the module can
            // tell: nothing was written.
            Some(Err(
                ProducerError::Full
                | ProducerError::NoRoom
                | ProducerError::TooLarge
                | ProducerError::BadLength
                | ProducerError::BadKind
                | ProducerError::SequenceExhausted
                | ProducerError::BadGeneration
                | ProducerError::Backing
                | ProducerError::Internal,
            ))
            | None => {
                counts.dropped = counts.dropped.saturating_add(1);
                Err(Refused::Dropped)
            }
        }
    }

    pub fn counts(&self) -> QueryCounts {
        self.lock().1
    }
}

/// What became of the requests a module handed to `inject`, since the
/// session began.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InjectCounts {
    /// Written to the inject ring.
    pub sent: u64,
    /// Refused with -1: the inject ring had no room.
    pub dropped: u64,
    /// Refused with -2: not a valid 6.1 `InjectRequest` for this session's
    /// generation, or `request_id` was not strictly increasing.
    pub invalid: u64,
    /// Refused with -4: `--mev-inject` is not enabled for this session.
    pub unavailable: u64,
    /// Direct wakes issued to `mevInject` (`inject_parked != 0` after publish).
    pub wakes: u64,
    /// `GateDecision` records written to the inject ring.
    pub gate_sent: u64,
    /// `GateDecision` records dropped because the inject ring had no room.
    pub gate_dropped: u64,
    /// `GateDecision` calls refused with -2 (invalid framing, generation, or code).
    pub gate_invalid: u64,
    /// `GateDecision` calls refused with -4 (validator does not advertise `WELCOME_CAP_GATE`).
    pub gate_unavailable: u64,
}

struct InjectOpen {
    producer: InboundProducer,
    order: InjectOrder,
    inject_parked: RoU32,
    inject_wake: WakeCell,
    gate_enabled: bool,
}

enum InjectState {
    /// `--mev-inject` is off (or peer is below protocol 1.5): valid requests
    /// return `MEV_UNAVAILABLE` without touching shared memory.
    Unavailable,
    /// `--mev-inject` is enabled for this session.
    Open(Box<InjectOpen>),
    /// Closed: subsequent calls immediately return `MEV_CLOSED`.
    Closed,
}

/// The module's end of the inject ring of this session's R (design 5.4, 6,
/// 15.4). `inject` may be called from any module thread, so the one producer
/// and its monotonic `request_id` gate ([`InjectOrder`]) sit behind one lock,
/// held only for validation, one non-blocking ring publish, and an optional
/// futex wake when `mevInject` is parked.
pub struct InjectChannel {
    generation: u64,
    inner: Mutex<(InjectState, InjectCounts)>,
}

impl InjectChannel {
    fn new(generation: u64) -> Self {
        Self {
            generation,
            inner: Mutex::new((InjectState::Unavailable, InjectCounts::default())),
        }
    }

    fn lock(&self) -> MutexGuard<'_, (InjectState, InjectCounts)> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens the channel with this session's inject ring producer and wake
    /// handles (`welcome.inject_enabled()`, `welcome.gate_enabled()`). Has no
    /// effect if already closed.
    pub fn open(
        &self,
        producer: InboundProducer,
        inject_parked: RoU32,
        inject_wake: WakeCell,
        gate_enabled: bool,
    ) {
        let mut inner = self.lock();
        if !matches!(inner.0, InjectState::Closed) {
            inner.0 = InjectState::Open(Box::new(InjectOpen {
                producer,
                order: InjectOrder::new(),
                inject_parked,
                inject_wake,
                gate_enabled,
            }));
        }
    }

    /// Immediately closes the channel and releases its shared-memory handles so
    /// every subsequent call returns `MEV_CLOSED` without touching SHM.
    pub fn close(&self) {
        let dropped = {
            let mut inner = self.lock();
            std::mem::replace(&mut inner.0, InjectState::Closed)
        };
        drop(dropped);
    }

    /// Validates and non-blockingly publishes one `InjectRequest` onto the
    /// inject ring. Never blocks.
    pub fn send(&self, request: &[u8]) -> Result<(), Refused> {
        let parsed = InjectRequestView::parse(request, Framing::Exact)
            .ok()
            .filter(|view| view.generation() == self.generation)
            .map(|view| view.request_id());
        let mut inner = self.lock();
        let (state, counts) = &mut *inner;
        if matches!(state, InjectState::Closed) {
            return Err(Refused::Closed);
        }
        let Some(request_id) = parsed else {
            counts.invalid = counts.invalid.saturating_add(1);
            return Err(Refused::Invalid);
        };
        let open = match state {
            InjectState::Closed => return Err(Refused::Closed),
            InjectState::Unavailable => {
                counts.unavailable = counts.unavailable.saturating_add(1);
                return Err(Refused::Unavailable);
            }
            InjectState::Open(open) => open,
        };
        if !open.order.admit(request_id) {
            counts.invalid = counts.invalid.saturating_add(1);
            return Err(Refused::Invalid);
        }
        match open.producer.publish(KIND_INJECT_REQUEST, 0, request) {
            Ok(_) => {
                counts.sent = counts.sent.saturating_add(1);
                if open.inject_parked.load_seq_cst() != 0 {
                    open.inject_wake.bump();
                    let _ = open.inject_wake.wake(1);
                    counts.wakes = counts.wakes.saturating_add(1);
                }
                Ok(())
            }
            Err(
                ProducerError::Full
                | ProducerError::NoRoom
                | ProducerError::TooLarge
                | ProducerError::BadLength
                | ProducerError::BadKind
                | ProducerError::SequenceExhausted
                | ProducerError::BadGeneration
                | ProducerError::Backing
                | ProducerError::Internal,
            ) => {
                counts.dropped = counts.dropped.saturating_add(1);
                Err(Refused::Dropped)
            }
        }
    }

    /// Validates and non-blockingly publishes one `GateDecision` (ABI 1.2 /
    /// protocol 1.6) onto the inject ring. Never blocks and never touches
    /// [`InjectOrder`].
    pub fn send_gate_decision(&self, decision: &[u8]) -> Result<(), Refused> {
        let valid = GateDecision::parse(decision, Framing::Exact)
            .ok()
            .is_some_and(|rec| rec.generation == self.generation && rec.decision_kind().is_some());
        let mut inner = self.lock();
        let (state, counts) = &mut *inner;
        if matches!(state, InjectState::Closed) {
            return Err(Refused::Closed);
        }
        if !valid {
            counts.gate_invalid = counts.gate_invalid.saturating_add(1);
            return Err(Refused::Invalid);
        }
        let open = match state {
            InjectState::Closed => return Err(Refused::Closed),
            InjectState::Unavailable => {
                counts.gate_unavailable = counts.gate_unavailable.saturating_add(1);
                return Err(Refused::Unavailable);
            }
            InjectState::Open(open) => open,
        };
        if !open.gate_enabled {
            counts.gate_unavailable = counts.gate_unavailable.saturating_add(1);
            return Err(Refused::Unavailable);
        }
        match open.producer.publish(KIND_GATE_DECISION, 0, decision) {
            Ok(_) => {
                counts.gate_sent = counts.gate_sent.saturating_add(1);
                if open.inject_parked.load_seq_cst() != 0 {
                    open.inject_wake.bump();
                    let _ = open.inject_wake.wake(1);
                    counts.wakes = counts.wakes.saturating_add(1);
                }
                Ok(())
            }
            Err(
                ProducerError::Full
                | ProducerError::NoRoom
                | ProducerError::TooLarge
                | ProducerError::BadLength
                | ProducerError::BadKind
                | ProducerError::SequenceExhausted
                | ProducerError::BadGeneration
                | ProducerError::Backing
                | ProducerError::Internal,
            ) => {
                counts.gate_dropped = counts.gate_dropped.saturating_add(1);
                Err(Refused::Dropped)
            }
        }
    }

    #[cfg(test)]
    pub fn counts(&self) -> InjectCounts {
        self.lock().1
    }
}

pub struct Shared {
    pub generation: u64,
    /// `NO_STOP`, `CLEAN_PENDING` or the code of the [`Exit`] in force. Only
    /// the first two ever change. Every decision about the exit code is a
    /// read-modify-write of this one word, so all threads agree on its order
    /// on any architecture.
    stop: AtomicU8,
    /// The feed thread saw `VControl.generation` equal this session's.
    activated: AtomicBool,
    /// `mev_destroy` returned (or there was no instance); the process is
    /// about to exit.
    finished: AtomicBool,
    /// The control thread's first diagnostic. That thread never writes to
    /// stderr (a module thread can hold the stderr lock inside a blocked
    /// write, and the shutdown deadline lives on that thread); the session
    /// reports this on an orderly exit.
    diagnostic: OnceLock<String>,
    pub inject: InjectChannel,
    pub subscribe: PendingSubscription,
    pub query: QueryChannel,
}

/// Longest diagnostic kept, in bytes.
pub const MAX_DIAGNOSTIC_BYTES: usize = 512;

impl Shared {
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            stop: AtomicU8::new(NO_STOP),
            activated: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            diagnostic: OnceLock::new(),
            inject: InjectChannel::new(generation),
            subscribe: PendingSubscription::new(generation),
            query: QueryChannel::new(generation),
        }
    }

    /// Keeps `message` if it is the first one; no I/O, never waits on
    /// anything but a concurrent first `note`. Cut at a character boundary
    /// to [`MAX_DIAGNOSTIC_BYTES`].
    pub fn note(&self, message: String) {
        let mut message = message;
        let end = message.floor_char_boundary(MAX_DIAGNOSTIC_BYTES);
        message.truncate(end);
        let _ = self.diagnostic.set(message);
    }

    pub fn diagnostic(&self) -> Option<&str> {
        self.diagnostic.get().map(String::as_str)
    }

    /// Records that a signal asked for the stop, before the Goodbye is sent.
    /// `true` if no stop was requested or pending: the caller then sends the
    /// Goodbye and requests [`Exit::Clean`]. Until it does, [`Self::stop`]
    /// is still `None`, so a feed thread that sees the session end cannot end
    /// the process before the Goodbye is out. A fatal error meanwhile keeps
    /// its own code and does not wait for the Goodbye.
    ///
    /// This and a request for [`Exit::Detached`] exclude each other, and the
    /// first one decides. So if the end of the session and the signal arrive
    /// together, the code is 2 and no Goodbye is sent if a thread recorded
    /// the end before the control thread took the signal, else it is 0.
    pub fn begin_clean_stop(&self) -> bool {
        let taken = self.replace_stop(NO_STOP, CLEAN_PENDING);
        if taken {
            self.inject.close();
        }
        taken
    }

    pub fn clean_stop_pending(&self) -> bool {
        self.stop.load(Ordering::SeqCst) == CLEAN_PENDING
    }

    /// Requests the end of the session. The first request decides the exit
    /// code; `true` if this was it. While a clean stop is pending, a request
    /// for [`Exit::Detached`] is refused (the validator may end the session
    /// as soon as it has the Goodbye); any other is taken.
    pub fn request_stop(&self, exit: Exit) -> bool {
        let taken = self.replace_stop(NO_STOP, exit.code())
            || (exit != Exit::Detached && self.replace_stop(CLEAN_PENDING, exit.code()));
        if taken {
            self.inject.close();
        }
        taken
    }

    fn replace_stop(&self, from: u8, to: u8) -> bool {
        self.stop
            .compare_exchange(from, to, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// The exit code in force; `None` while a clean stop is only pending.
    pub fn stop(&self) -> Option<Exit> {
        match self.stop.load(Ordering::SeqCst) {
            CLEAN_PENDING..=NO_STOP => None,
            // Only codes of `Exit` are ever stored.
            code => Some(Exit::from_code(code).unwrap_or(Exit::Protocol)),
        }
    }

    pub fn set_activated(&self) {
        self.activated.store(true, Ordering::SeqCst);
    }

    pub fn activated(&self) -> bool {
        self.activated.load(Ordering::SeqCst)
    }

    pub fn mark_finished(&self) {
        self.finished.store(true, Ordering::SeqCst);
    }

    pub fn finished(&self) -> bool {
        self.finished.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub mod tests {
    use {
        super::*,
        mev_api::{
            control::{Frame, MAX_FRAME_BYTES},
            wire::{SubscribeHeader, encode_subscribe},
        },
    };

    /// A subscription body with that many keys.
    pub fn body(sub_version: u64, owners: usize, accounts: usize) -> Vec<u8> {
        let header = SubscribeHeader {
            sub_version,
            flags: 0,
            max_account_bytes: 0,
            num_owner_programs: u32::try_from(owners).unwrap(),
            num_accounts: u32::try_from(accounts).unwrap(),
        };
        let mut out = vec![0u8; SubscribeHeader::SIZE + 32 * (owners + accounts)];
        let owners = vec![[3u8; 32]; owners];
        let accounts = vec![[7u8; 32]; accounts];
        let len = encode_subscribe(&mut out, &header, &owners, &accounts).unwrap();
        out.truncate(len);
        out
    }

    /// The `sub_version` of a Subscribe frame.
    pub fn version(frame: &[u8]) -> u64 {
        let Ok(Frame::Subscribe(subscribe)) = Frame::parse(frame) else {
            panic!("not a Subscribe frame");
        };
        subscribe.body.header.sub_version
    }

    fn counts(queued: u64, sent: u64, replaced: u64, invalid: u64) -> SubscribeCounts {
        SubscribeCounts {
            queued,
            sent,
            replaced,
            invalid,
        }
    }

    #[test]
    fn frames_carry_the_generation_and_the_body() {
        let pending = PendingSubscription::new(42);
        let sent = body(5, 0, 3);
        pending.push(&sent).unwrap();
        let frame = pending.take().unwrap();
        assert!(frame.len() <= MAX_FRAME_BYTES as usize);
        let Ok(Frame::Subscribe(parsed)) = Frame::parse(&frame) else {
            panic!("not a Subscribe frame");
        };
        assert_eq!(parsed.generation, 42);
        assert_eq!(parsed.body_bytes, &sent[..]);
        assert!(pending.take().is_none());
        assert_eq!(pending.counts(), counts(1, 0, 0, 0));
        pending.mark_sent();
        assert_eq!(pending.counts(), counts(1, 1, 0, 0));
    }

    #[test]
    fn a_newer_subscription_replaces_an_unsent_one() {
        let pending = PendingSubscription::new(1);
        for newest in 1..=1_000 {
            assert_eq!(pending.push(&body(newest, 0, 1)), Ok(()));
        }
        assert_eq!(version(&pending.take().unwrap()), 1_000);
        assert!(pending.take().is_none());
        assert_eq!(pending.counts(), counts(1_000, 0, 999, 0));
        // One that was taken is not replaced.
        assert_eq!(pending.push(&body(1_001, 0, 1)), Ok(()));
        assert_eq!(pending.counts(), counts(1_001, 0, 999, 0));
    }

    #[test]
    fn invalid_bodies_are_refused_and_replace_nothing() {
        let pending = PendingSubscription::new(1);
        let mut short = body(2, 0, 2);
        short.pop();
        let huge = vec![0u8; MAX_SUBSCRIBE_PAYLOAD_BYTES];
        for waiting in [false, true] {
            if waiting {
                pending.push(&body(1, 0, 2)).unwrap();
            }
            for invalid in [&short[..], &[], &huge] {
                assert_eq!(pending.push(invalid), Err(Refused::Invalid));
            }
        }
        assert_eq!(version(&pending.take().unwrap()), 1);
        assert!(pending.take().is_none());
        assert_eq!(pending.counts(), counts(1, 0, 0, 6));
    }

    /// Several module threads and the control thread at once: everything is
    /// accepted, the counts add up, and what is left at the end is the last
    /// one of some thread.
    #[test]
    fn concurrent_subscriptions_add_up() {
        const THREADS: u64 = 4;
        const EACH: u64 = 5_000;
        let pending = PendingSubscription::new(1);
        let running = AtomicBool::new(true);
        let taken = std::thread::scope(|scope| {
            let sender = scope.spawn(|| {
                let mut taken = Vec::new();
                loop {
                    let last = !running.load(Ordering::SeqCst);
                    if let Some(frame) = pending.take() {
                        taken.push(version(&frame));
                        pending.mark_sent();
                    }
                    let now = pending.counts();
                    assert!((0..=1).contains(&(now.queued - now.sent - now.replaced)));
                    if last {
                        return taken;
                    }
                }
            });
            let modules: Vec<_> = (0..THREADS)
                .map(|thread| {
                    let pending = &pending;
                    scope.spawn(move || {
                        (1..=EACH).all(|n| {
                            let version = thread * EACH + n;
                            pending.push(&body(version, 0, 1)).is_ok()
                        })
                    })
                })
                .collect();
            let accepted: Vec<_> = modules.into_iter().map(|m| m.join()).collect();
            running.store(false, Ordering::SeqCst);
            assert!(accepted.iter().all(|all| matches!(all, Ok(true))));
            sender.join().unwrap()
        });
        let last = *taken.last().unwrap();
        assert_eq!(last % EACH, 0, "{last} is not the last one of a thread");
        for thread in 0..THREADS {
            let own = (thread * EACH + 1)..=((thread + 1) * EACH);
            let seen: Vec<_> = taken.iter().filter(|v| own.contains(*v)).collect();
            assert!(seen.is_sorted_by(|a, b| a < b), "thread {thread}: {seen:?}");
        }
        let sent = taken.len() as u64;
        let queued = THREADS * EACH;
        assert_eq!(pending.counts(), counts(queued, sent, queued - sent, 0));
    }

    #[test]
    fn the_first_diagnostic_is_kept_and_bounded() {
        let shared = Shared::new(3);
        assert_eq!(shared.diagnostic(), None);
        shared.note("é".repeat(MAX_DIAGNOSTIC_BYTES));
        shared.note("second".to_string());
        let kept = shared.diagnostic().unwrap();
        assert!(kept.len() <= MAX_DIAGNOSTIC_BYTES);
        assert!(kept.starts_with('é'));
    }

    #[test]
    fn first_stop_request_wins() {
        let shared = Shared::new(3);
        assert_eq!(shared.stop(), None);
        assert!(shared.request_stop(Exit::Detached));
        assert!(!shared.request_stop(Exit::Clean));
        assert_eq!(shared.stop(), Some(Exit::Detached));
        assert!(!shared.begin_clean_stop());
        assert_eq!(shared.stop(), Some(Exit::Detached));
    }

    #[test]
    fn a_pending_clean_stop_refuses_only_detached() {
        for exit in [Exit::Clean, Exit::Protocol, Exit::Module, Exit::Usage] {
            let shared = Shared::new(3);
            assert!(shared.begin_clean_stop());
            assert!(!shared.begin_clean_stop());
            assert!(shared.clean_stop_pending());
            assert!(!shared.request_stop(Exit::Detached));
            assert_eq!(shared.stop(), None);
            assert!(shared.request_stop(exit));
            assert!(!shared.clean_stop_pending());
            assert!(!shared.request_stop(Exit::Clean));
            assert_eq!(shared.stop(), Some(exit));
        }
    }

    /// A signal and the end of the session at the same time: one wins, both
    /// threads agree on which, and the code follows.
    #[test]
    fn a_simultaneous_signal_and_detach_have_one_winner() {
        for _ in 0..200 {
            let shared = Shared::new(3);
            let start = std::sync::Barrier::new(2);
            let (signal, detach) = std::thread::scope(|scope| {
                let signal = scope.spawn(|| {
                    start.wait();
                    let taken = shared.begin_clean_stop();
                    if taken {
                        shared.request_stop(Exit::Clean);
                    }
                    taken
                });
                start.wait();
                let detach = shared.request_stop(Exit::Detached);
                (signal.join().unwrap(), detach)
            });
            assert_ne!(signal, detach);
            let expected = if signal { Exit::Clean } else { Exit::Detached };
            assert_eq!(shared.stop(), Some(expected));
        }
    }
}
