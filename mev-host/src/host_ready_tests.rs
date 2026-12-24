//! The two writes of a global host's gate change: its own gate and the
//! process's hook gate. A reader who finds the host ready must find the hook
//! gate up, so the hook gate goes up first and comes down last.

#![allow(clippy::unwrap_used)]

use {
    super::tests::host,
    crate::{
        global::{
            enabled, install,
            tests::{Globals, Seen, seen},
        },
        session::Session,
    },
    std::sync::Arc,
};

#[test]
fn a_global_promotion_raises_the_hook_gate_before_the_host_is_ready() {
    let _globals = Globals::take();
    let host = host();
    install(&host);
    // A promotion as far as the pointer, short of the gates.
    let session = Arc::new(Session::create(&host.region, 1).unwrap());
    host.prepare_session(&session);
    host.session.store(Some(session));
    let hosts = [&host];
    let idle = Seen {
        enabled: 0,
        installed: 1,
        ready: 0,
        attached: 0,
        generation: 0,
    };
    assert_eq!(seen(&hosts, &host), idle);

    let mut between = None;
    host.set_active_stepped(true, || between = Some(seen(&hosts, &host)));
    let after = seen(&hosts, &host);
    eprintln!("between: {between:?}\nafter:   {after:?}");

    assert_eq!(
        between,
        Some(Seen { enabled: 1, ..idle }),
        "between the writes"
    );
    let attached = Seen {
        enabled: 1,
        installed: 1,
        ready: 1,
        attached: 1,
        generation: 1,
    };
    assert_eq!(after, attached);
}

/// A stop that arrives between the two writes of an opening wins: neither
/// gate is left open. It does not wait for the gate lock, which the opening
/// holds.
#[test]
fn a_stop_during_an_opening_leaves_both_gates_closed() {
    let _globals = Globals::take();
    let host = host();
    install(&host);
    let session = Arc::new(Session::create(&host.region, 1).unwrap());
    host.prepare_session(&session);
    host.session.store(Some(session));

    host.set_active_stepped(true, || host.request_shutdown());

    // (hook gate, host's own gate)
    assert_eq!((u8::from(enabled()), u8::from(host.is_active())), (0, 0));
}

/// A control. Only the two gates are read between the writes: a detach holds
/// the lock a status takes while it changes them.
#[test]
fn a_global_close_withdraws_readiness_before_the_hook_gate() {
    let _globals = Globals::take();
    let host = host();
    install(&host);
    let session = Session::create(&host.region, 1).unwrap();
    drop(host.install_session(Arc::new(session)));
    // (hook gate, host's own gate)
    let gates = || (u8::from(enabled()), u8::from(host.is_active()));
    assert_eq!(gates(), (1, 1));

    let mut between = None;
    host.set_active_stepped(false, || between = Some(gates()));
    let after = gates();
    eprintln!("between: {between:?}, after: {after:?}");

    assert_eq!(between, Some((1, 0)), "between the writes");
    assert_eq!(after, (0, 0));
}
