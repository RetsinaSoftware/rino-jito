//! What a reader of the process globals sees while a host is installed, and
//! which host drives the hook gate afterwards.
//!
//! A ready host that [`global_host`] returns must find the hook gate up. The
//! tests here, and those of a promotion beside `Host`, change the process
//! globals, so each of them holds [`Globals`].

#![allow(clippy::unwrap_used)]

use {
    super::{
        ServiceRefusal, configured, enabled, gate_lock, global_host, install,
        install_locked_stepped, install_service, install_service_checked, install_service_stepped,
        store_url_unless_installed, uninstall, uninstall_if, uninstall_service,
    },
    crate::{
        config::{ExcludedUrl, HostConfig},
        host::{Host, lock, tests::host},
        session::Session,
    },
    mev_api::layout::{LayoutConfig, Limits},
    std::{
        path::PathBuf,
        sync::{
            Arc, Mutex, MutexGuard,
            atomic::{AtomicBool, Ordering::SeqCst},
            mpsc,
        },
        thread,
        time::Duration,
    },
};

static PROCESS_GLOBALS: Mutex<()> = Mutex::new(());

/// The process globals for one test: nothing installed when it is taken, and
/// nothing left installed when it is dropped, a failed assertion included.
pub(crate) struct Globals(#[allow(dead_code)] MutexGuard<'static, ()>);

impl Globals {
    pub(crate) fn take() -> Self {
        let guard = lock(&PROCESS_GLOBALS);
        uninstall();
        Self(guard)
    }
}

impl Drop for Globals {
    fn drop(&mut self) {
        // Runs before the lock is released.
        uninstall();
    }
}

/// What a reader sees, 0 and 1 for false and true.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Seen {
    /// The hook gate, [`enabled`].
    pub(crate) enabled: u8,
    /// Which of the test's hosts [`global_host`] returns, counted from 1;
    /// 0 for none.
    pub(crate) installed: u8,
    /// The observed host's own gate.
    pub(crate) ready: u8,
    /// `attached` and `generation` of that host's status.
    pub(crate) attached: u8,
    pub(crate) generation: u64,
}

/// Takes no gate lock, so it may run between the writes of a transition.
/// Not for one that detaches under the lock a status takes.
pub(crate) fn seen(hosts: &[&Arc<Host>], observed: &Host) -> Seen {
    let installed = global_host().map_or(0, |global| {
        let index = hosts.iter().position(|host| Arc::ptr_eq(host, &global));
        u8::try_from(index.unwrap().saturating_add(1)).unwrap()
    });
    let status = observed.status();
    Seen {
        enabled: u8::from(enabled()),
        installed,
        ready: u8::from(observed.is_active()),
        attached: u8::from(status.attached),
        generation: status.generation,
    }
}

/// Attaches session `generation` to `host`.
fn attach(host: &Host, generation: u64) {
    let session = Session::create(&host.region, generation).unwrap();
    drop(host.install_session(Arc::new(session)));
}

/// [`install`], returning what `observe` saw between its two writes.
fn install_observing(host: &Arc<Host>, observe: impl FnOnce() -> Seen) -> Seen {
    let mut between = None;
    let gate = gate_lock();
    let replaced = install_locked_stepped(host, false, || between = Some(observe()));
    drop(gate);
    drop(replaced);
    between.unwrap()
}

#[test]
fn a_ready_host_is_not_discoverable_before_the_hook_gate_is_up() {
    let _globals = Globals::take();
    let ready = host();
    attach(&ready, 1);
    let hosts = [&ready];

    let between = install_observing(&ready, || seen(&hosts, &ready));
    let after = seen(&hosts, &ready);
    eprintln!("between: {between:?}\nafter:   {after:?}");

    let expected = Seen {
        enabled: 1,
        installed: 0,
        ready: 1,
        attached: 1,
        generation: 1,
    };
    assert_eq!(between, expected, "between the writes");
    assert_eq!(
        after,
        Seen {
            installed: 1,
            ..expected
        }
    );
}

#[test]
fn a_ready_successor_is_not_discoverable_before_the_hook_gate_is_up() {
    let _globals = Globals::take();
    let (idle, ready) = (host(), host());
    install(&idle);
    attach(&ready, 1);
    let hosts = [&idle, &ready];

    let between = install_observing(&ready, || seen(&hosts, &ready));
    let after = seen(&hosts, &ready);
    eprintln!("between: {between:?}\nafter:   {after:?}");

    let expected = Seen {
        enabled: 1,
        installed: 1,
        ready: 1,
        attached: 1,
        generation: 1,
    };
    assert_eq!(between, expected, "between the writes");
    assert_eq!(
        after,
        Seen {
            installed: 2,
            ..expected
        }
    );
}

/// A control: an idle successor is in place before the gate comes down, so
/// the ready host is never discoverable with the gate down.
#[test]
fn an_idle_successor_is_discoverable_before_the_hook_gate_comes_down() {
    let _globals = Globals::take();
    let (ready, idle) = (host(), host());
    install(&ready);
    attach(&ready, 1);
    let hosts = [&ready, &idle];

    let between = install_observing(&idle, || seen(&hosts, &idle));
    let after = seen(&hosts, &idle);
    eprintln!("between: {between:?}\nafter:   {after:?}");

    let expected = Seen {
        enabled: 1,
        installed: 2,
        ready: 0,
        attached: 0,
        generation: 0,
    };
    assert_eq!(between, expected, "between the writes");
    assert_eq!(
        after,
        Seen {
            enabled: 0,
            ..expected
        }
    );
    // The host that was replaced keeps its own gate.
    assert!(ready.is_active());
}

/// A control: only the installed host moves the hook gate. A ready
/// replacement keeps it up, and neither the host it replaced, a host never
/// installed nor a stale uninstall takes it down.
#[test]
fn only_the_installed_host_drives_the_hook_gate() {
    let _globals = Globals::take();
    let (first, second, outsider) = (host(), host(), host());
    let hosts = [&first, &second, &outsider];
    let up = |generation| Seen {
        enabled: 1,
        installed: 2,
        ready: 1,
        attached: 1,
        generation,
    };

    // Not installed: its own gate only.
    attach(&outsider, 7);
    assert_eq!(
        seen(&hosts, &outsider),
        Seen {
            installed: 0,
            enabled: 0,
            ..up(7)
        }
    );

    install(&first);
    attach(&first, 1);
    attach(&second, 2);
    install(&second);
    assert_eq!(seen(&hosts, &second), up(2));

    assert!(first.clear_session(1), "the replaced host detaches");
    assert_eq!(seen(&hosts, &second), up(2));
    assert!(outsider.clear_session(7));
    assert_eq!(seen(&hosts, &second), up(2));
    assert!(!uninstall_if(&first), "stale");
    assert_eq!(seen(&hosts, &second), up(2));

    assert!(second.clear_session(2));
    let detached = Seen {
        enabled: 0,
        ready: 0,
        attached: 0,
        ..up(2)
    };
    assert_eq!(seen(&hosts, &second), detached);
}

/// Installing a stopped host, its session still in place, leaves the hook
/// gate down.
#[test]
fn installing_a_stopped_host_leaves_the_hook_gate_down() {
    let _globals = Globals::take();
    let stopped = host();
    attach(&stopped, 1);
    stopped.request_shutdown();

    install(&stopped);

    let closed = Seen {
        enabled: 0,
        installed: 1,
        ready: 0,
        attached: 0,
        generation: 0,
    };
    assert_eq!(seen(&[&stopped], &stopped), closed);
}

/// A control: nothing a stopped host does after it was replaced reaches its
/// successor's hook gate.
#[test]
fn a_stopped_host_leaves_its_successors_hook_gate_alone() {
    let _globals = Globals::take();
    let (stopped, successor) = (host(), host());
    install(&stopped);
    attach(&stopped, 1);
    stopped.request_shutdown();
    attach(&successor, 2);
    install(&successor);
    let up = Seen {
        enabled: 1,
        installed: 2,
        ready: 1,
        attached: 1,
        generation: 2,
    };
    let hosts = [&stopped, &successor];

    assert!(stopped.clear_session(1));
    assert_eq!(seen(&hosts, &successor), up, "after its detach");
    attach(&stopped, 3);
    assert_eq!(seen(&hosts, &successor), up, "after a late attach");
    assert!(!uninstall_if(&stopped));
    assert_eq!(seen(&hosts, &successor), up, "after a stale uninstall");
}

/// A control: removing a host from the globals closes the hook gate and
/// leaves the host's own gate to its direct publishers.
#[test]
fn an_uninstalled_host_stays_ready_for_direct_publishers() {
    let _globals = Globals::take();
    let host = host();
    install(&host);
    attach(&host, 1);
    let mut publisher = host.publisher();

    assert!(uninstall_if(&host));
    let removed = Seen {
        enabled: 0,
        installed: 0,
        ready: 1,
        attached: 1,
        generation: 1,
    };
    assert_eq!(seen(&[&host], &host), removed);
    assert_eq!(publisher.tap().map(|tap| tap.generation()), Some(1));

    assert!(host.clear_session(1));
    assert!(publisher.tap().is_none());
    assert!(!enabled());
}

// ---- design 30: a URL slot against the installation ----

fn url_slot() -> Arc<arc_swap::ArcSwap<Option<String>>> {
    Arc::new(arc_swap::ArcSwap::from_pointee(None))
}

fn url_of(slot: &arc_swap::ArcSwap<Option<String>>) -> Option<String> {
    (*slot.load_full()).clone()
}

const URL: &str = "https://203.0.113.1:50056";

/// [`host`] whose service installation reads `url`.
fn host_excluding(url: &Arc<arc_swap::ArcSwap<Option<String>>>) -> Arc<Host> {
    let mut config = HostConfig::new(PathBuf::from("/nonexistent/mev.sock"));
    config.layout = LayoutConfig {
        feed_ring_count: 6,
        feed_ring_bytes: 65_536,
        inject_ring_bytes: 32_768,
        query_ring_bytes: 65_536,
    };
    config.limits = Limits {
        max_record_bytes: 4096,
        ..Limits::default()
    };
    config.excluded_url = Some(Arc::clone(url) as ExcludedUrl);
    Host::new(config).unwrap()
}

/// With nothing installed a URL is stored; with any host installed (a raw
/// installation here) it is refused and the slot keeps its value, while a
/// clear is always stored; after a clean removal a URL is stored again.
#[test]
fn a_url_is_stored_only_while_no_host_is_installed() {
    let _globals = Globals::take();
    let slot = url_slot();
    assert!(store_url_unless_installed(&slot, Some(URL.to_owned())));
    assert_eq!(url_of(&slot).as_deref(), Some(URL));
    assert!(store_url_unless_installed(&slot, None));

    let host = host();
    install(&host);
    assert!(!store_url_unless_installed(&slot, Some(URL.to_owned())));
    assert_eq!(url_of(&slot), None, "nothing stored");
    slot.store(Arc::new(Some("http://left.example:50055".to_owned())));
    assert!(store_url_unless_installed(&slot, None), "a clear is stored");
    assert_eq!(url_of(&slot), None);

    assert!(uninstall_if(&host));
    assert!(store_url_unless_installed(&slot, Some(URL.to_owned())));
    assert_eq!(url_of(&slot).as_deref(), Some(URL));
}

/// Store first: a service whose own slot holds a URL is not installed, and
/// nothing changes; once the slot is cleared it is, and then a URL is
/// refused.
#[test]
fn a_service_is_not_installed_while_its_url_is_set() {
    let _globals = Globals::take();
    let slot = url_slot();
    assert!(store_url_unless_installed(&slot, Some(URL.to_owned())));
    let host = host_excluding(&slot);

    assert_eq!(
        install_service_checked(&host),
        Err(ServiceRefusal::Excluded)
    );
    assert!(!install_service(&host));
    assert!(global_host().is_none());
    assert!(!configured());

    assert!(store_url_unless_installed(&slot, None));
    assert_eq!(install_service_checked(&host), Ok(()));
    assert!(global_host().is_some_and(|global| Arc::ptr_eq(&global, &host)));
    assert!(!store_url_unless_installed(&slot, Some(URL.to_owned())));
    assert_eq!(url_of(&slot), None);
}

/// Installation first: a store that comes while a service installation
/// holds the gate lock waits for it and is then refused. The store is
/// started from inside the installation, between its two writes, so the
/// order is fixed; it cannot finish while the lock is held.
#[test]
fn a_store_during_a_service_installation_waits_and_is_refused() {
    let _globals = Globals::take();
    let slot = url_slot();
    let host = host_excluding(&slot);
    let finished = Arc::new(AtomicBool::new(false));
    let (calling_tx, calling_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let store = thread::spawn({
        let slot = Arc::clone(&slot);
        let finished = Arc::clone(&finished);
        move || {
            go_rx.recv().unwrap();
            calling_tx.send(()).unwrap();
            let stored = store_url_unless_installed(&slot, Some(URL.to_owned()));
            finished.store(true, SeqCst);
            stored
        }
    });

    let installed = install_service_stepped(&host, || {
        go_tx.send(()).unwrap();
        calling_rx.recv().unwrap();
        thread::sleep(Duration::from_millis(50));
        assert!(!finished.load(SeqCst), "the store waits for the gate lock");
    });

    assert_eq!(installed, Ok(()));
    assert!(!store.join().unwrap(), "refused once the host is installed");
    assert_eq!(url_of(&slot), None);
    assert!(global_host().is_some_and(|global| Arc::ptr_eq(&global, &host)));
}

/// A service whose shutdown finished incomplete stays installed and keeps
/// refusing URLs; so does the service that replaces it. Only a clean
/// removal lets a URL be stored again.
#[test]
fn an_incomplete_service_keeps_refusing_urls_until_cleanly_removed() {
    let _globals = Globals::take();
    let slot = url_slot();
    let stuck = host_excluding(&slot);
    assert_eq!(install_service_checked(&stuck), Ok(()));
    stuck.publish_finished_incomplete();
    assert!(!uninstall_service(&stuck), "left installed");
    assert!(configured());
    assert!(!store_url_unless_installed(&slot, Some(URL.to_owned())));

    let successor = host_excluding(&slot);
    assert_eq!(install_service_checked(&successor), Ok(()), "replaces it");
    assert!(!store_url_unless_installed(&slot, Some(URL.to_owned())));

    assert!(uninstall_service(&successor));
    assert!(!configured());
    assert!(store_url_unless_installed(&slot, Some(URL.to_owned())));
    assert_eq!(url_of(&slot).as_deref(), Some(URL));
    // A service whose own slot now holds that URL is refused.
    let refused = host_excluding(&slot);
    assert_eq!(
        install_service_checked(&refused),
        Err(ServiceRefusal::Excluded)
    );
}
