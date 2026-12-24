//! The process-global installation, in its own test binary: the configured
//! flag, the gate, worker thread starts, and thread-local publishers that
//! never outlive their installation.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use {
    common::*,
    mev_api::access::Load64,
    mev_host::{
        Host, configured, enabled, install, origin, thread_start, uninstall, with_publisher,
    },
    std::{sync::Arc, thread},
};

#[test]
fn install_gate_and_thread_local_publishers() {
    let dir_a = TestDir::new();
    let dir_b = TestDir::new();
    assert!(!configured());
    assert!(!enabled());
    // Unconfigured: a worker start does nothing; its origin stays 0.
    thread::spawn(|| {
        thread_start(1);
        assert_eq!(origin(), 0);
        assert!(with_publisher(|_| ()).is_none());
    })
    .join()
    .unwrap();

    let a = Host::new(config(&dir_a)).unwrap();
    install(&a);
    assert!(configured());
    assert!(!enabled(), "no session attached");

    // A worker created while configured gets its publisher at start, and
    // keeps its origin.
    let worker_host = thread::spawn(|| {
        thread_start(2);
        assert_eq!(origin(), 2);
        with_publisher(|publisher| Arc::clone(publisher.host())).unwrap()
    })
    .join()
    .unwrap();
    assert!(Arc::ptr_eq(&worker_host, &a));
    drop(worker_host);

    // A hook reached from inside another hook's closure is refused: its
    // closure does not run and the outer call completes with its own value.
    let nested = || with_publisher(|_| with_publisher(|_| panic!("the refused hook ran")));
    let contention = || a.status().totals.events_contention;
    // Without a session the refusal is not counted.
    assert_eq!(nested(), Some(None));
    assert_eq!(contention(), 0);

    // The gate follows the installed host's session.
    a.start_service().unwrap();
    a.start_accepting().unwrap();
    let runner = attach_global(&a, &dir_a.socket());
    assert!(enabled());
    // With a session each refused hook is counted exactly once (design
    // 24.5), mirrored to V, and the thread's next hook runs as usual.
    assert_eq!(nested(), Some(None));
    assert_eq!(contention(), 1);
    assert_eq!(with_publisher(|_| 7), Some(7));
    let twice = with_publisher(|_| [with_publisher(|_| ()), with_publisher(|_| ())]);
    assert_eq!(twice, Some([None, None]));
    assert_eq!(contention(), 3);
    // A refused hook tried neither ring's lock (design 24.5, 25.2).
    let refused = a.status().totals;
    assert_eq!(
        (refused.ring2_try_lock_misses, refused.ring3_try_lock_misses),
        (0, 0)
    );
    // A competing installation made while this thread's hook holds its
    // publisher: the refused hook is charged to the host that publisher
    // belongs to (`a`, with a session), not to the one installed meanwhile.
    let b = Host::new(config(&dir_b)).unwrap();
    let competing = with_publisher(|publisher| {
        install(&b);
        let refused: Option<()> = with_publisher(|_| panic!("the refused hook ran"));
        install(&a);
        (Arc::as_ptr(publisher.host()), refused)
    });
    assert_eq!(competing, Some((Arc::as_ptr(&a), None)));
    assert_eq!(contention(), 4);
    assert_eq!(b.status().totals.events_contention, 0);
    assert!(enabled(), "open as soon as the reinstall returns");
    assert_eq!(with_publisher(|_| 7), Some(7));
    wait_until("the mirrored count", || {
        runner.control.dropped_events_contention.load_seq_cst() == 4
    });
    drop(runner);
    wait_until("the gate to close", || !enabled());

    // A new installation replaces this thread's publisher. Made inside a
    // hook whose host has no session, its refused hook is counted nowhere.
    let here_a = with_publisher(|publisher| Arc::as_ptr(publisher.host())).unwrap();
    assert_eq!(here_a, Arc::as_ptr(&a));
    let unattached: Option<Option<()>> = with_publisher(|_| {
        install(&b);
        with_publisher(|_| panic!("the refused hook ran"))
    });
    assert_eq!(unattached, Some(None));
    assert_eq!(contention(), 4);
    assert_eq!(b.status().totals.events_contention, 0);
    let here_b = with_publisher(|publisher| Arc::as_ptr(publisher.host())).unwrap();
    assert_eq!(here_b, Arc::as_ptr(&b));
    // The pool ring this thread took from `a` went back to it.
    assert_eq!(a.status().pool_rings_claimed, 0);

    uninstall();
    assert!(!configured());
    assert!(!enabled());
    assert!(with_publisher(|_| ()).is_none());
    // Unconfigured again: a new worker's start leaves its origin at 0.
    thread::spawn(|| {
        thread_start(2);
        assert_eq!(origin(), 0);
        assert!(with_publisher(|_| ()).is_none());
    })
    .join()
    .unwrap();
    a.shutdown();
}
