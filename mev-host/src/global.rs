//! The process-global host, the hook gate and the configured flag.
//!
//! [`enabled`] is what every publication hook checks first: one relaxed load
//! of a static and a branch, before any thread-local, lock or clock. It
//! follows the gate of the installed host, opening before that gate does and
//! closing after it, so an installed host that reports a session attached
//! always has it open. In between it can be open with nothing to publish to,
//! which a hook finds out from the host. A stop closes the host's own gate at
//! once and leaves this one to follow ([`Host::request_shutdown`]).
//!
//! [`configured`] is set from [`install`] or [`install_service`] (before
//! worker threads are created) until the host is uninstalled, whether or not
//! a session is attached. A service whose shutdown was incomplete is not
//! uninstalled ([`uninstall_service`]): its stopped host stays until another
//! installation replaces it.
//! Worker thread starts check it, through [`thread_start`], to set their
//! origin and create their publisher off the commit path, so the first
//! attached publish of a worker that already existed is correct and does no
//! first-use work.
//!
//! A hook thread reaches its [`Publisher`] through [`with_publisher`]. The
//! installation is read lock-free; no hook path takes a lock. The
//! thread-local publisher is tied to the installation it was created under:
//! after [`uninstall`] or a new [`install`] it is dropped (returning its ring
//! to the host it came from) and created again, so one host's state never
//! leaks into another's. Only installing, uninstalling and the session
//! thread's gate changes take the gate lock. A removed installation is
//! dropped after the lock is released: it can hold the last reference to its
//! host, whose destructor runs code of whoever configured it.

use {
    crate::{
        host::{Host, lock},
        publisher::Publisher,
    },
    arc_swap::ArcSwapOption,
    std::{
        cell::{Cell, RefCell},
        sync::{
            Arc, Mutex, MutexGuard,
            atomic::{
                AtomicBool, AtomicU64,
                Ordering::{Relaxed, SeqCst},
            },
        },
    },
};

/// One installation: the host and a number no other installation has.
struct Installation {
    epoch: u64,
    host: Arc<Host>,
    /// Made by [`install_service`]: gives way to another service once the
    /// host has finished incomplete.
    service: bool,
}

static GATE: AtomicBool = AtomicBool::new(false);
static CONFIGURED: AtomicBool = AtomicBool::new(false);
static DESHRED_WANTED: AtomicBool = AtomicBool::new(false);
static EPOCH: AtomicU64 = AtomicU64::new(0);
static INSTALLED: ArcSwapOption<Installation> = ArcSwapOption::const_empty();
static GATE_LOCK: Mutex<()> = Mutex::new(());

/// This thread's publisher and the installation it was created under.
struct State {
    epoch: u64,
    publisher: Option<Publisher>,
}

/// One thread's hook state, in one thread-local value (one initialization,
/// one destructor; `state` drops first, and the publisher in it holds its
/// own reference to its host).
struct Local {
    /// Borrowed mutably for the whole of a hook: a second borrow is a hook
    /// reached from inside another hook's closure, and is refused.
    state: RefCell<State>,
    /// The host of `state.publisher`, kept beside it so that a refused hook
    /// can count its loss while the outer hook holds `state`. Written only
    /// by the hook that holds `state`, at the points where it sets or clears
    /// the publisher, and never borrowed across a call: a refused hook's
    /// shared borrow begins and ends inside the outer hook's closure, where
    /// nothing writes it.
    host: RefCell<Option<Arc<Host>>>,
}

impl Local {
    /// Sets the cached host with the publisher it belongs to.
    fn set_host(&self, host: Option<Arc<Host>>) {
        // Cannot be borrowed here (see `host`); never panics regardless.
        if let Ok(mut cached) = self.host.try_borrow_mut() {
            *cached = host;
        }
    }

    /// Counts one refused hook on the host whose publisher this thread's
    /// outer hook is using, if that host has a session attached: two
    /// thread-local borrow checks, one relaxed load and one atomic add. No
    /// load of the installation, lock, retry loop, allocation or call back
    /// into [`with_publisher`]. `mevStatus` mirrors the counter to V.
    fn count_refused(&self) {
        let Ok(cached) = self.host.try_borrow() else {
            return;
        };
        let Some(host) = cached.as_ref() else {
            return;
        };
        if host.is_active() {
            host.stats.events_contention.fetch_add(1, Relaxed);
        }
    }
}

thread_local! {
    static LOCAL: Local = const {
        Local {
            state: RefCell::new(State {
                epoch: 0,
                publisher: None,
            }),
            host: RefCell::new(None),
        }
    };
    static ORIGIN: Cell<u8> = const { Cell::new(0) };
}

/// The hook gate: open whenever the installed host has a session attached,
/// and for a while before and after (see the module documentation). One
/// relaxed load.
#[inline(always)]
pub fn enabled() -> bool {
    GATE.load(Relaxed)
}

/// The feature is configured in this process (`--mev-socket`).
#[inline(always)]
pub fn configured() -> bool {
    CONFIGURED.load(Relaxed)
}

/// Whether the installed host's attached session currently wants deshredded
/// transactions (`SUB_WANT_DESHRED`). One relaxed load; false when no host is
/// installed, no session is attached, or the subscription does not request
/// deshred.
#[inline(always)]
pub fn deshred_wanted() -> bool {
    DESHRED_WANTED.load(Relaxed)
}

/// Serialises gate changes with installation. Never taken on a validator
/// thread.
pub(crate) fn gate_lock() -> MutexGuard<'static, ()> {
    lock(&GATE_LOCK)
}

/// Sets the gate; the caller holds [`gate_lock`].
pub(crate) fn set_gate(value: bool) {
    GATE.store(value, SeqCst);
}

/// Sets the process-global deshred-wanted flag; the caller holds [`gate_lock`].
pub(crate) fn set_deshred_wanted(value: bool) {
    DESHRED_WANTED.store(value, SeqCst);
}

/// Makes `host` the process-global host, replacing any other.
pub fn install(host: &Arc<Host>) {
    let gate = gate_lock();
    let replaced = install_locked(host, false);
    drop(gate);
    if let Some(previous) = &replaced {
        previous.host.notify_detach();
    }
    drop(replaced);
}

/// Makes `host` the process-global host only if none is installed, checked
/// and installed under the one gate lock; `false` (nothing changed) when
/// another host is installed.
pub fn install_if_vacant(host: &Arc<Host>) -> bool {
    let gate = gate_lock();
    if INSTALLED.load().is_some() {
        return false;
    }
    // Vacant: nothing is replaced.
    let replaced = install_locked(host, false);
    drop(gate);
    drop(replaced);
    true
}

/// Whether a new service may take this installation: there is none, or it is
/// that of a service whose host has finished incomplete.
fn open_to_a_service(installed: Option<&Arc<Installation>>) -> bool {
    installed.is_none_or(|installed| installed.service && installed.host.finished_incomplete())
}

/// Whether [`install_service`] would install now, for refusing a startup
/// before it creates anything. Lock-free; the installation decides.
pub fn service_installable() -> bool {
    open_to_a_service(INSTALLED.load().as_ref())
}

/// The installation of a service, which is the validator's: makes `host` the
/// process-global host if none is installed, or in place of a service whose
/// shutdown finished incomplete. Checked and installed under the one gate
/// lock; `false` (nothing changed) otherwise. A host installed by
/// [`install`] or [`install_if_vacant`] is never replaced here.
/// [`install_service_checked`], telling only whether it installed.
pub fn install_service(host: &Arc<Host>) -> bool {
    install_service_checked(host).is_ok()
}

/// Why [`install_service_checked`] installed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceRefusal {
    /// Another host is installed, and it is not a service whose shutdown
    /// finished incomplete.
    Occupied,
    /// The host's [`HostConfig::excluded_url`] holds a URL (design 30).
    ///
    /// [`HostConfig::excluded_url`]: crate::HostConfig::excluded_url
    Excluded,
}

/// [`install_service`], saying why it refused. Besides the installation,
/// the host's own [`HostConfig::excluded_url`] is read under the gate lock
/// (one lock-free load, no code of the caller), so that against a
/// [`store_url_unless_installed`] into the same slot exactly one wins: the
/// store, and this refuses with [`ServiceRefusal::Excluded`], or this, and
/// the store is refused.
///
/// [`HostConfig::excluded_url`]: crate::HostConfig::excluded_url
pub fn install_service_checked(host: &Arc<Host>) -> Result<(), ServiceRefusal> {
    install_service_stepped(host, || ())
}

/// [`install_service_checked`], running `between` under the gate lock
/// between the installation's two writes (see [`install_locked_stepped`]).
fn install_service_stepped(host: &Arc<Host>, between: impl FnOnce()) -> Result<(), ServiceRefusal> {
    let gate = gate_lock();
    if !open_to_a_service(INSTALLED.load().as_ref()) {
        return Err(ServiceRefusal::Occupied);
    }
    if host.attach_excluded() {
        return Err(ServiceRefusal::Excluded);
    }
    let replaced = install_locked_stepped(host, true, between);
    drop(gate);
    if let Some(previous) = &replaced {
        previous.host.notify_detach();
    }
    drop(replaced);
    Ok(())
}

/// Stores `url` in `slot` (design 30: a BAM URL, the one a validator
/// connects to or one BAM discovery selected) unless a host is installed in
/// this process; `false`, with nothing stored, if one is. A host whose
/// shutdown was incomplete is still installed and still refuses; one
/// cleanly uninstalled no longer does. A URL is checked and stored under the
/// one gate lock, against which [`install_service_checked`] reads its host's
/// slot, so a store and an installation never both succeed. Clearing
/// (`None`) is never refused and takes no lock.
///
/// Under the lock there is one load, one swap and nothing else: the new
/// value is allocated before it and the previous one dropped after it. Lock
/// order: a caller may hold its own lock (BAM discovery's selection lock)
/// when it calls this; nothing that holds the gate lock takes another.
pub fn store_url_unless_installed<T>(slot: &arc_swap::ArcSwap<Option<T>>, url: Option<T>) -> bool {
    let url = Arc::new(url);
    if url.is_none() {
        drop(slot.swap(url));
        return true;
    }
    let gate = gate_lock();
    if INSTALLED.load().is_some() {
        drop(gate);
        drop(url);
        return false;
    }
    let previous = slot.swap(url);
    drop(gate);
    drop(previous);
    true
}

/// Ends the installation of a service that has been joined ([`Host::join`]):
/// [`uninstall_if`], except that a host whose shutdown finished incomplete is
/// left installed, stopped, for [`install_service`] to replace. Returns
/// whether it was uninstalled.
pub fn uninstall_service(host: &Arc<Host>) -> bool {
    !host.finished_incomplete() && uninstall_if(host)
}

/// Uninstalls `host` only if it is the installed one, compared and removed
/// under the one gate lock, so a stale owner never removes its successor.
/// Returns whether it was installed.
pub fn uninstall_if(host: &Arc<Host>) -> bool {
    let gate = gate_lock();
    let installed = INSTALLED
        .load()
        .as_ref()
        .is_some_and(|installed| Arc::ptr_eq(&installed.host, host));
    let removed = if installed { uninstall_locked() } else { None };
    drop(gate);
    if let Some(previous) = &removed {
        previous.host.notify_detach();
    }
    drop(removed);
    installed
}

/// Installs `host`; the caller holds [`gate_lock`] and drops what is
/// returned, the replaced installation, after releasing it.
#[must_use]
fn install_locked(host: &Arc<Host>, service: bool) -> Option<Arc<Installation>> {
    install_locked_stepped(host, service, || ())
}

/// [`install_locked`], running `between` between its two writes, the
/// installation and the gate, so that a test can look at what a reader would
/// see there.
///
/// The order of the two writes depends on the incoming host's readiness,
/// sampled once. For a ready one the gate opens before the host can be found;
/// otherwise the gate closes after it has taken the place of its predecessor,
/// which may be ready.
///
/// The gate lock keeps sessions from opening or closing the host's gate
/// meanwhile, but not a stop: [`Host::request_shutdown`] takes no lock. A
/// stop that lands after a ready sample leaves the host installed with the
/// hook gate open, while the host itself refuses every admission. The hook
/// gate then stays open as after any stop of the installed host, until its
/// session is cleared or it is removed or replaced.
#[must_use]
fn install_locked_stepped(
    host: &Arc<Host>,
    service: bool,
    between: impl FnOnce(),
) -> Option<Arc<Installation>> {
    if let Some(previous) = INSTALLED.load().as_ref() {
        previous.host.is_global.store(false, SeqCst);
    }
    let epoch = EPOCH.fetch_add(1, SeqCst).saturating_add(1);
    host.is_global.store(true, SeqCst);
    let installation = Arc::new(Installation {
        epoch,
        host: Arc::clone(host),
        service,
    });
    let publish = || {
        let replaced = INSTALLED.swap(Some(installation));
        CONFIGURED.store(true, SeqCst);
        replaced
    };
    if host.is_ready() {
        GATE.store(true, SeqCst);
        DESHRED_WANTED.store(host.deshred_wanted(), SeqCst);
        between();
        publish()
    } else {
        let replaced = publish();
        between();
        GATE.store(false, SeqCst);
        DESHRED_WANTED.store(false, SeqCst);
        replaced
    }
}

/// Removes the process-global host and closes the gate. Thread-local
/// publishers of the removed host are dropped on their next use or when
/// their thread exits.
pub fn uninstall() {
    let gate = gate_lock();
    let removed = uninstall_locked();
    drop(gate);
    if let Some(previous) = &removed {
        previous.host.notify_detach();
    }
    drop(removed);
}

/// As [`install_locked`], for removal.
#[must_use]
fn uninstall_locked() -> Option<Arc<Installation>> {
    let removed = INSTALLED.swap(None);
    if let Some(previous) = &removed {
        previous.host.is_global.store(false, SeqCst);
    }
    EPOCH.fetch_add(1, SeqCst);
    GATE.store(false, SeqCst);
    DESHRED_WANTED.store(false, SeqCst);
    CONFIGURED.store(false, SeqCst);
    removed
}

/// The installed host, if any. Lock-free.
pub fn global_host() -> Option<Arc<Host>> {
    INSTALLED
        .load()
        .as_ref()
        .map(|installed| Arc::clone(&installed.host))
}

/// Borrows the currently installed host's active session [`Filter`] lock-free
/// without cloning an `Arc<Session>` or `Arc<Filter>` past the closure.
#[inline]
pub fn with_active_filter<R>(f: impl FnOnce(&crate::filter::Filter) -> R) -> Option<R> {
    if !enabled() {
        return None;
    }
    let installed = INSTALLED.load();
    let installed = installed.as_ref()?;
    installed.host.with_active_filter(f)
}

/// Whether the currently installed host has `--mev-inject` enabled and an
/// attached session that negotiated protocol `>= 1.6` (`WELCOME_CAP_GATE`).
pub fn active_session_gate_capable() -> bool {
    if !enabled() {
        return false;
    }
    INSTALLED
        .load()
        .as_ref()
        .is_some_and(|installed| installed.host.active_session_gate_capable())
}

/// Runs `f` with this thread's publisher of the installed host, creating it
/// on first use. `None` when no host is installed or the thread is shutting
/// down. Callers check [`enabled`] first. Takes no lock.
///
/// Also `None`, with `f` not run, when this thread is already inside
/// `with_publisher` (a hook reached from within another hook's closure, such
/// as from the stock store a standalone tap runs): the refused hook
/// publishes nothing, and it is counted once in `dropped_events_contention`
/// (design 24.5) of the host whose publisher the outer call is using, if
/// that host has a session attached; an installation made meanwhile is not
/// consulted or charged. The outer call is unaffected.
pub fn with_publisher<R>(f: impl FnOnce(&mut Publisher) -> R) -> Option<R> {
    LOCAL
        .try_with(|local| {
            let Ok(mut state) = local.state.try_borrow_mut() else {
                local.count_refused();
                return None;
            };
            let installed = INSTALLED.load();
            let Some(installed) = installed.as_ref() else {
                // Return the ring of an earlier installation.
                state.publisher = None;
                local.set_host(None);
                return None;
            };
            if state.epoch != installed.epoch || state.publisher.is_none() {
                // Drop the publisher of an earlier installation first.
                state.publisher = None;
                local.set_host(None);
                // Once per thread and installation, at `thread_start` or
                // lazily in the thread's first hook, so before that hook's
                // filter decision and whatever it decides: claims a
                // statistics slot (a shared read-modify-write, counted),
                // warms the session pointer (may allocate arc-swap's
                // per-thread node) and reads the clock once. Later calls
                // reuse the publisher and do none of this.
                state.publisher = Some(installed.host.publisher());
                local.set_host(Some(Arc::clone(&installed.host)));
                state.epoch = installed.epoch;
            }
            state.publisher.as_mut().map(f)
        })
        .ok()
        .flatten()
}

/// Called once at the start of a worker thread. When the feature is
/// configured, sets its origin and creates the thread's publisher.
/// Unconfigured, one relaxed load and a branch: the origin thread-local is
/// not touched (it stays 0, its initial value), and no publisher is made.
pub fn thread_start(origin: u8) {
    if !configured() {
        return;
    }
    set_origin(origin);
    let _ = with_publisher(|_| ());
}

/// Sets this thread's transaction origin (design 5.1): 1 banking and BAM
/// workers, 2 bundle stage, 3 `mevInject`; 0 otherwise.
pub fn set_origin(origin: u8) {
    let _ = ORIGIN.try_with(|cell| cell.set(origin));
}

/// This thread's transaction origin.
pub fn origin() -> u8 {
    ORIGIN.try_with(Cell::get).unwrap_or(0)
}

#[cfg(test)]
#[path = "global_tests.rs"]
pub(crate) mod tests;
