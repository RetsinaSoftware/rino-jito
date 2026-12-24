//! The service-window budget of a host (`crate::epoch`, section 4.5).
//! [`Host::new_validator`], the validator's constructor, builds a host that
//! has one wherever the cells' 128-bit compare-and-swap is lock-free, and
//! otherwise a stock host (the per-thread budget of `crate::quota`, the same
//! 2 % rule), logged once. [`Host::new`] is the explicit legacy constructor:
//! stock on every host. There is no operator switch.
//!
//! - Construction checks, once, that the cells' 128-bit compare-and-swap
//!   is lock-free on this host ([`Host::new_validator`] then falls back to
//!   stock; the dev/test `Host::new_with_service_windows` refuses with
//!   [`HostError::Config`] and builds nothing). Epoch 1 opens on the
//!   service's clock (`CLOCK_MONOTONIC`, or the injected `status_clock` of
//!   a test) as the host is built, before any call is served.
//! - The session thread registers each generation's ledger as it admits
//!   the session, before the Welcome is sent ([`Host::attach_ledger`]).
//! - `mevStatus` compares one local deadline every round and closes only
//!   when it is due ([`Host::close_windows`]), reading the service clock
//!   again inside the close, on both sides of each cell's swap, for every
//!   window's bounds; attached or not, so a
//!   replaced generation is assessed with no session live. Each close
//!   judges the last five windows together (design 26.5.2). While calls
//!   are sampled, a share over the limit is a suspicion, and five windows,
//!   from the next but one on, are timed exactly (design 26.5.3). Only a crossing in
//!   those posts a budget detach, the first one, and only for the ledger of
//!   the session live at that moment, naming its generation; a replaced
//!   generation's crossing, or one of a ledger nobody holds, posts nothing.
//! - The `mev-feed` datapoint takes the maxima of the closed epochs since
//!   the previous one ([`Host::take_window_report`]), from its one emitter,
//!   and what the live session was last judged at ([`Host::live_tap_share`]).

#[cfg(feature = "dev-context-only-utils")]
use super::lock;
#[cfg(feature = "dev-context-only-utils")]
use crate::epoch::Phase;
#[cfg(feature = "dev-context-only-utils")]
use std::{
    collections::TryReserveError,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use {
    super::Host,
    crate::{
        config::{HostConfig, HostError},
        epoch::{Assessment, Capability, LastJudged, Registry, Report},
        host::monotonic_ns,
        operator_log::LOG_TARGET,
        session::Session,
    },
    std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed as RelaxedFlag},
    },
};

/// The refusal of a host with service windows where they cannot be built.
#[cfg(any(test, feature = "dev-context-only-utils"))]
const UNSUPPORTED: &str =
    "service windows: no lock-free 128-bit compare-and-swap on this build and host";

/// A CPU without a lock-free 128-bit compare-and-swap (tests force it).
#[cfg(any(test, feature = "dev-context-only-utils"))]
const NOT_LOCK_FREE: Capability = Capability {
    lock_free: false,
    always_lock_free: false,
};

/// What this build and host offer service windows, and whether this host
/// has them; for receipts, so that a stock host is never taken for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceWindowCapability {
    /// This host was built with service windows.
    pub windows: bool,
    /// A lock-free 128-bit compare-and-swap, known at compile time or
    /// detected at run time.
    pub lock_free: bool,
    /// Known at compile time (x86_64: the `cmpxchg16b` target feature).
    pub always_lock_free: bool,
    /// The backend, in words.
    pub backend: &'static str,
}

/// One ledger's assessment of one closed epoch, as the service made it
/// (dev only): the service's own figures, never the publishers'.
#[cfg(feature = "dev-context-only-utils")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceAssessment {
    pub generation: u64,
    /// Unique per ledger: two ledgers of one generation exist when an
    /// admission failed after registering (that one is held by nobody,
    /// shows `released` and a zero peak, and is assessed once).
    pub ledger: u64,
    pub epoch: u64,
    /// The epoch's own bounds on the service clock: the reports' and the
    /// due check's. Each cell has its own window instead (`worst_*`), which
    /// can begin and end elsewhere.
    pub start_ns: u64,
    pub end_ns: u64,
    pub length_ns: u64,
    pub ppm: u64,
    /// The largest single publisher's spend in any one cell's window.
    pub peak_ns: u64,
    /// The cell of `peak_ns`: not necessarily `worst_cell`.
    pub peak_cell: usize,
    /// The ledger's first epoch with `crossed`.
    pub first_crossing: bool,
    /// This epoch was timed exactly, so the judged windows all were, or are
    /// the nominal empty ones before them.
    pub exact: bool,
    /// Some cell is over the budget as estimated from sampled windows: this
    /// close began the check, which starts with the next epoch but one.
    pub suspected: bool,
    /// `exact`, and `judged_spend_ns · 10⁶ > ppm · judged_length_ns`: some
    /// cell is over the budget.
    pub crossed: bool,
    /// The cell that was judged, with the sums of its last five closed
    /// windows, this epoch's included and those from before the session or
    /// before exact timing as no spend over the nominal length. If it is not
    /// over, no cell is. The epoch between a suspicion and the first exactly
    /// timed one is not judged: 0 over 0. The sums of five `u64` can exceed a
    /// `u64`.
    pub judged_cell: usize,
    pub judged_spend_ns: u128,
    pub judged_length_ns: u128,
    /// That spend's share of that length, rounded down: what a detach for
    /// this crossing reports.
    pub judged_share_ppm: u64,
    /// The worst cell's share of its own window in this epoch alone, rounded
    /// down; `u64::MAX` for a spend over an empty window (an injected clock
    /// only). An observation: above `ppm` it need not be a crossing.
    pub share_ppm: u64,
    /// The cell with the largest share of its own window, and that window:
    /// what `share_ppm` is of. Not necessarily `judged_cell`.
    pub worst_cell: usize,
    pub worst_start_ns: u64,
    pub worst_end_ns: u64,
    pub worst_length_ns: u64,
    pub worst_spend_ns: u64,
    /// The ledger's last assessment: no session held it any more.
    pub released: bool,
    /// A budget detach naming `generation` was posted: a first crossing of
    /// the ledger of the session live at that moment. What the session ends
    /// for is decided later, and can be something else.
    pub detach_posted: bool,
}

/// What a dev host keeps of the service's closes.
#[cfg(feature = "dev-context-only-utils")]
#[derive(Default)]
struct Evidence {
    /// Pre-reserved by [`Host::enable_service_assessment_log`]; pushed to
    /// only below its capacity.
    log: Vec<ServiceAssessment>,
    enabled: bool,
    overflow: u64,
    /// [`Host::set_service_close_delay_for_tests`].
    delay: Duration,
    delayed_closes: u64,
    /// The open epoch whose close was last delayed: never twice.
    delay_guard: u64,
}

pub(crate) struct Windows {
    capability: Capability,
    registry: Option<Registry>,
    /// Sampled `TX_COMMIT` taps of a mode this host does not budget.
    #[cfg(feature = "dev-context-only-utils")]
    refused_modes: AtomicU64,
    /// Taken under the registry's lock (assessments) or alone, never the
    /// other way round.
    #[cfg(feature = "dev-context-only-utils")]
    evidence: Mutex<Evidence>,
}

impl Windows {
    /// Stock with `choice` the capability the caller detected (kept for the
    /// report); otherwise the registry, its epoch 1 open on the service's
    /// clock now, and the capability the proof was decided from: no second
    /// query either way.
    pub(super) fn new(
        config: &HostConfig,
        choice: Result<crate::epoch::LockFree, Capability>,
    ) -> Result<Self, HostError> {
        let (capability, registry) = match choice {
            Err(capability) => (capability, None),
            Ok(proof) => {
                // Before the proof is consumed by the registry.
                let capability = proof.capability();
                let start_ns = match &config.status_clock {
                    Some(clock) => clock(),
                    None => monotonic_ns(),
                };
                let registry = Registry::new(
                    proof,
                    config.stat_slots,
                    config.timing.tap_share_window_ns,
                    config.timing.tap_share_ppm,
                    start_ns,
                )
                .map_err(|error| match error {
                    crate::epoch::EpochError::Alloc => HostError::Alloc,
                    crate::epoch::EpochError::Unsupported | crate::epoch::EpochError::Config => {
                        HostError::Config("service windows")
                    }
                })?;
                (capability, Some(registry))
            }
        };
        Ok(Self {
            capability,
            registry,
            #[cfg(feature = "dev-context-only-utils")]
            refused_modes: AtomicU64::new(0),
            #[cfg(feature = "dev-context-only-utils")]
            evidence: Mutex::new(Evidence::default()),
        })
    }
}

/// Set by the first validator host built without service windows, so the
/// fallback is logged once per process.
static STOCK_FALLBACK_LOGGED: AtomicBool = AtomicBool::new(false);

impl Host {
    /// The validator's host (section 4.5): [`Host::new`] with the
    /// service-window budget of design 26.5 wherever this build and CPU
    /// have a lock-free 128-bit compare-and-swap, detected once here. Every
    /// tap of every kind on such a host charges its publisher's one budget
    /// per generation, assessed by `mevStatus` over service-defined epochs:
    /// each cell's last five windows against `timing.tap_share_ppm` of their
    /// actual duration, and once more under exact timing before it detaches
    /// anything (`crate::epoch`), and the validator's `TX_COMMIT` hook takes the windowed route.
    ///
    /// Elsewhere, the stock host of [`Host::new`] (logged once per
    /// process): the per-thread budget of `crate::quota` under the same
    /// configured share, and the staged `TX_COMMIT` route. That is the only
    /// fallback; every other error is returned as [`Host::new`] returns it.
    pub fn new_validator(config: HostConfig) -> Result<Arc<Self>, HostError> {
        Self::validator_with(config, Capability::detect())
    }

    /// [`Host::new_validator`] deciding from `capability` alone (tests force
    /// the stock fallback with it).
    fn validator_with(config: HostConfig, capability: Capability) -> Result<Arc<Self>, HostError> {
        match capability.lock_free() {
            Ok(proof) => Self::build(config, Ok(proof)),
            Err(_) => {
                if !STOCK_FALLBACK_LOGGED.swap(true, RelaxedFlag) {
                    log::warn!(
                        target: LOG_TARGET,
                        "mev host: {}; the validator uses the stock per-thread tap-share budget \
                         and the staged TX_COMMIT route",
                        capability.backend()
                    );
                }
                Self::build(config, Err(capability))
            }
        }
    }

    /// [`Host::new_validator`] that refuses instead of falling back: with [`HostError::Config`], nothing built, where the budget's
    /// 128-bit compare-and-swap is not lock-free. Benches and tests only.
    #[cfg(any(test, feature = "dev-context-only-utils"))]
    pub fn new_with_service_windows(config: HostConfig) -> Result<Arc<Self>, HostError> {
        Self::service_windows_with(config, Capability::detect())
    }

    /// [`Host::new_validator`] as it is on a CPU without a lock-free 128-bit
    /// compare-and-swap, whatever this one offers: the stock fallback, for
    /// tests of the validator's stock route.
    #[cfg(any(test, feature = "dev-context-only-utils"))]
    pub fn new_validator_without_lock_free_for_tests(
        config: HostConfig,
    ) -> Result<Arc<Self>, HostError> {
        Self::validator_with(config, NOT_LOCK_FREE)
    }

    /// The refusal is decided from `capability` alone (tests force it).
    #[cfg(any(test, feature = "dev-context-only-utils"))]
    fn service_windows_with(
        config: HostConfig,
        capability: Capability,
    ) -> Result<Arc<Self>, HostError> {
        let proof = capability
            .lock_free()
            .map_err(|_| HostError::Config(UNSUPPORTED))?;
        Self::build(config, Ok(proof))
    }

    /// Whether this host has service windows: the validator's `TX_COMMIT`
    /// dispatch asks its publisher ([`crate::Publisher::has_service_windows`]),
    /// which decided it once, at its construction.
    pub fn has_service_windows(&self) -> bool {
        self.windows.registry.is_some()
    }

    /// See [`ServiceWindowCapability`].
    pub fn service_window_capability(&self) -> ServiceWindowCapability {
        let capability = self.windows.capability;
        ServiceWindowCapability {
            windows: self.windows.registry.is_some(),
            lock_free: capability.lock_free,
            always_lock_free: capability.always_lock_free,
            backend: capability.backend(),
        }
    }

    /// The registry, on a host with service windows.
    #[inline(always)]
    pub(crate) fn service_windows(&self) -> Option<&Registry> {
        self.windows.registry.as_ref()
    }

    /// The host epoch a tap reads at its entry: one relaxed load on a host
    /// with service windows, 0 (and no load) on a stock one.
    #[inline(always)]
    pub(crate) fn entry_epoch(&self) -> u64 {
        self.windows.registry.as_ref().map_or(0, Registry::epoch)
    }

    /// The session thread's admission: `session` with its generation's
    /// ledger on a host with service windows, as it is on a stock one;
    /// `None`, and the attach is refused like any failed preparation, if
    /// the ledger cannot be allocated. Before the Welcome: nothing can see
    /// the session yet. If the admission fails later, the ledger is held
    /// by nobody and the next close assesses it once (peak 0, released)
    /// and drops it; it never posts a detach.
    pub(crate) fn attach_ledger(&self, session: Session) -> Option<Session> {
        let Some(registry) = self.windows.registry.as_ref() else {
            return Some(session);
        };
        match registry.register(session.generation) {
            Ok(ledger) => Some(session.with_ledger(ledger)),
            Err(error) => {
                if let Some(suppressed) = self.log_budgets.ledger.admit(log::Level::Warn) {
                    log::warn!(
                        target: LOG_TARGET,
                        "mev host: no budget ledger for generation {}: {error:?}{suppressed}",
                        session.generation
                    );
                }
                None
            }
        }
    }

    /// The first deadline of `mevStatus`'s due check: the end of the open
    /// epoch's first window; never, on a stock host.
    pub(crate) fn window_due_ns(&self) -> u64 {
        self.windows
            .registry
            .as_ref()
            .map_or(u64::MAX, due_after_open)
    }

    /// `mevStatus`, every round, attached or not: nothing but a compare
    /// with `due_ns` unless the open epoch is due; then (after a test's
    /// delay, if one is set) the close, and `due_ns` moves to the next
    /// epoch's. `now_ns` is the round's reading of the service clock, taken
    /// before the close waits for the registry's lock: it only decides that
    /// a close is due. The close reads the service clock again under that
    /// lock, before the first cell's swap, after each cell's swap and once
    /// more, and bounds every window and the epoch's end with those
    /// readings (`crate::epoch`).
    pub(crate) fn close_windows(&self, now_ns: u64, due_ns: &mut u64) {
        if now_ns < *due_ns {
            return;
        }
        let Some(registry) = self.windows.registry.as_ref() else {
            *due_ns = u64::MAX;
            return;
        };
        #[cfg(feature = "dev-context-only-utils")]
        let now_ns = self.delay_close(registry, now_ns);
        let closed = registry.close(
            now_ns,
            || self.status_now(),
            |assessment| self.assessed(assessment),
        );
        *due_ns = match closed {
            Some(closed) => closed.end_ns.saturating_add(registry.window_ns()),
            None => due_after_open(registry),
        };
    }

    /// One ledger's assessment, under the registry's lock: a first
    /// crossing posts a budget detach if, and only if, the ledger is that
    /// of the session live now. The request is that session's own, so even
    /// if it is replaced right after this check, its successor is never
    /// detached for its predecessor's spend. A suspicion is counted under the
    /// same condition. A ledger that is not live never is again, so there
    /// are never more confirmed than suspected.
    fn assessed(&self, assessment: &Assessment) {
        let mut posted = false;
        if assessment.suspected || assessment.first_crossing {
            self.with_live(assessment, |session| {
                if assessment.first_crossing {
                    self.stats.count_tap_share_confirmed();
                    session
                        .budget
                        .post_service_share(session.generation, assessment.judged.share_ppm);
                    posted = true;
                } else {
                    self.stats.count_tap_share_suspicion();
                }
            });
        }
        #[cfg(feature = "dev-context-only-utils")]
        self.record_assessment(assessment, posted);
        #[cfg(not(feature = "dev-context-only-utils"))]
        let _ = posted;
    }

    /// Runs `with` on the live session if the assessed ledger is its.
    fn with_live(&self, assessment: &Assessment, with: impl FnOnce(&Session)) {
        let live = self.session.load();
        let live = live.as_deref().filter(|session| {
            session.generation == assessment.generation
                && session
                    .ledger()
                    .is_some_and(|ledger| ledger.serial() == assessment.ledger)
        });
        if let Some(session) = live {
            with(session);
        }
    }

    /// What the ledger of the live session was last judged at; 0 and sampled
    /// without one, before its first close, and on a stock host.
    pub(crate) fn live_tap_share(&self) -> LastJudged {
        self.session
            .load()
            .as_deref()
            .and_then(Session::ledger)
            .map_or_else(LastJudged::default, |ledger| ledger.last_judged())
    }

    /// The maxima of the epochs closed since the previous `mev-feed`
    /// datapoint, taken by its one emitter; `None` on a stock host.
    pub(crate) fn take_window_report(&self) -> Option<Report> {
        self.windows.registry.as_ref().map(Registry::take_report)
    }
}

/// The end of the open epoch's first window; never past the last epoch.
fn due_after_open(registry: &Registry) -> u64 {
    let (epoch, start_ns) = registry.open();
    if epoch == u64::MAX {
        u64::MAX
    } else {
        start_ns.saturating_add(registry.window_ns())
    }
}

/// Instrumentation (dev only): cold, never on a tap.
#[cfg(feature = "dev-context-only-utils")]
impl Host {
    /// Keeps up to `cap` assessments from now on (call it before attaching,
    /// outside timed work); more are counted in
    /// [`Self::service_assessment_log_overflow`].
    pub fn enable_service_assessment_log(&self, cap: usize) -> Result<(), TryReserveError> {
        let mut evidence = lock(&self.windows.evidence);
        evidence.log.try_reserve_exact(cap)?;
        evidence.enabled = true;
        Ok(())
    }

    /// The assessments kept so far, in order.
    pub fn service_assessments(&self) -> Vec<ServiceAssessment> {
        lock(&self.windows.evidence).log.clone()
    }

    /// Assessments not kept for want of capacity.
    pub fn service_assessment_log_overflow(&self) -> u64 {
        lock(&self.windows.evidence).overflow
    }

    /// `(open epoch, its start)` on the service clock; `(0, 0)` on a stock
    /// host.
    pub fn service_epoch(&self) -> (u64, u64) {
        self.windows
            .registry
            .as_ref()
            .map_or((0, 0), Registry::open)
    }

    /// Makes `mevStatus` wait `delay` (a real sleep) before it reads the
    /// clock for each of the next `closes` due closes, so that those
    /// epochs are really longer. Never twice for one epoch.
    pub fn set_service_close_delay_for_tests(&self, delay: Duration, closes: u64) {
        let mut evidence = lock(&self.windows.evidence);
        evidence.delay = delay;
        evidence.delayed_closes = closes;
        evidence.delay_guard = 0;
    }

    /// Sampled `TX_COMMIT` taps refused for a mode that does not match
    /// this host: modes 1 to 4 on a host with service windows, a windowed
    /// mode on a stock host.
    pub fn service_window_mode_refusals(&self) -> u64 {
        self.windows.refused_modes.load(Relaxed)
    }

    pub(crate) fn refuse_window_mode(&self) {
        self.windows.refused_modes.fetch_add(1, Relaxed);
    }

    fn delay_close(&self, registry: &Registry, now_ns: u64) -> u64 {
        let delay = {
            let mut evidence = lock(&self.windows.evidence);
            let open = registry.epoch();
            if evidence.delayed_closes == 0 || evidence.delay_guard == open {
                return now_ns;
            }
            evidence.delay_guard = open;
            evidence.delayed_closes = evidence.delayed_closes.saturating_sub(1);
            evidence.delay
        };
        std::thread::sleep(delay);
        self.status_now()
    }

    fn record_assessment(&self, assessment: &Assessment, detach_posted: bool) {
        let mut evidence = lock(&self.windows.evidence);
        if !evidence.enabled {
            return;
        }
        if evidence.log.len() >= evidence.log.capacity() {
            evidence.overflow = evidence.overflow.saturating_add(1);
            return;
        }
        evidence.log.push(ServiceAssessment {
            generation: assessment.generation,
            ledger: assessment.ledger,
            epoch: assessment.epoch,
            start_ns: assessment.start_ns,
            end_ns: assessment.end_ns,
            length_ns: assessment.length_ns,
            ppm: assessment.ppm,
            peak_ns: assessment.peak_ns,
            peak_cell: assessment.peak_cell,
            first_crossing: assessment.first_crossing,
            exact: matches!(assessment.phase, Phase::Exact { .. }),
            suspected: assessment.suspected,
            crossed: assessment.crossed,
            judged_cell: assessment.judged.cell,
            judged_spend_ns: assessment.judged.share.spend_ns,
            judged_length_ns: assessment.judged.share.length_ns,
            judged_share_ppm: assessment.judged.share_ppm,
            share_ppm: assessment.share_ppm,
            worst_cell: assessment.worst.cell,
            worst_start_ns: assessment.worst.start_ns,
            worst_end_ns: assessment.worst.end_ns,
            worst_length_ns: assessment.worst.length_ns(),
            worst_spend_ns: assessment.worst.spend_ns,
            released: assessment.released,
            detach_posted,
        });
    }
}

/// Tests of this crate.
#[cfg(test)]
impl Host {
    /// [`Host::new_with_service_windows`] deciding from `lock_free` instead
    /// of the host: only ever to force the refusal.
    pub(crate) fn service_windows_unsupported_for_tests(
        config: HostConfig,
    ) -> Result<Arc<Self>, HostError> {
        Self::service_windows_with(config, NOT_LOCK_FREE)
    }

    /// `(delayed closes remaining, the open epoch whose close was last
    /// delayed)`.
    #[cfg(feature = "dev-context-only-utils")]
    pub(crate) fn service_close_delay_state_for_tests(&self) -> (u64, u64) {
        let evidence = lock(&self.windows.evidence);
        (evidence.delayed_closes, evidence.delay_guard)
    }

    /// A session of `generation` as the session thread admits it: with its
    /// ledger on a host with service windows.
    pub(crate) fn session_for_tests(
        &self,
        generation: u64,
    ) -> Result<Session, mev_api::shm::ShmError> {
        let session = Session::create(&self.region, generation)?;
        self.attach_ledger(session)
            .ok_or(mev_api::shm::ShmError::Alloc)
    }
}

#[cfg(all(test, feature = "dev-context-only-utils"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests;
