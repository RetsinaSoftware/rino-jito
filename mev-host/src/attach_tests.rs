//! What `status` says about a session against what a real [`Publisher`] can
//! do with it, around a promotion held between its two steps.
//!
//! A promotion puts the session in the pointer and then opens the publishers'
//! gate under the gate lock. Holding that lock stops a real
//! `promote_session` in between. A status must not call a session attached
//! while a publisher cannot tap it.
//!
//! The gate lock is the process's, so it is held only for one observation,
//! and nothing is asserted while it is held. No detach may be under way then:
//! it takes the gate lock while it holds the lock a status needs.

use {
    crate::{
        Host, Publish, Publisher, global::gate_lock, host::tests::host, session::Session,
        teardown::RetireLists,
    },
    mev_api::wire::KIND_TX_COMMIT,
    nix::libc::{ENOMEM, EPERM},
    std::{
        sync::{Arc, mpsc},
        thread,
        time::{Duration, Instant},
    },
};

/// Bound of every wait.
const BOUND: Duration = Duration::from_secs(10);

/// The publishers' gate, then `attached` (both 0 or 1), the generation and
/// the `mlock` outcome of a status.
type View = (u8, u8, u64, Option<i32>);

const NEVER_ATTACHED: View = (0, 0, 0, None);
const FIRST_DETACHED: View = (0, 0, 1, Some(ENOMEM));
const FIRST_ATTACHED: View = (1, 1, 1, Some(ENOMEM));
const SECOND_ATTACHED: View = (1, 1, 2, Some(EPERM));

/// `commit_seq`, taps, published records and the detaches by reason.
type Counters = (u64, u64, u64, [u64; 8]);

/// One status and then one attempt to tap.
#[derive(Clone, Copy, Debug)]
struct Observation {
    ordinal: u32,
    view: View,
    before: Counters,
    /// An admitted tap: its generation, the commit sequence number it
    /// reserved and what became of its record.
    tap: Option<(u64, u64, Publish)>,
    after: Counters,
}

/// A host ready to promote, as `mevSession` makes it.
fn promoting_host() -> Arc<Host> {
    let host = host();
    host.adopt_retire_lists(RetireLists::new().unwrap());
    host
}

/// A session whose `mlock` outcome tells it apart, whatever `mlock` did on
/// this machine.
fn session(host: &Host, generation: u64, mlock_errno: i32) -> Arc<Session> {
    let mut session = Session::create(&host.region, generation).unwrap();
    session.mlock_errno = Some(mlock_errno);
    Arc::new(session)
}

fn view(host: &Host) -> View {
    let status = host.status();
    (
        u8::from(host.is_active()),
        u8::from(status.attached),
        status.generation,
        status.session_mlock_errno,
    )
}

fn counters(host: &Host) -> Counters {
    let status = host.status();
    let totals = status.totals;
    (
        status.commit_seq,
        totals.taps,
        totals.published,
        totals.detaches,
    )
}

fn observe(host: &Host, publisher: &mut Publisher, ordinal: u32) -> Observation {
    let view = view(host);
    let before = counters(host);
    let tap = publisher.tap().map(|mut tap| {
        let generation = tap.generation();
        let seq = tap.reserve_seq(1);
        let outcome = tap.publish(KIND_TX_COMMIT, 64, |_, _| Some(64));
        (generation, seq, outcome)
    });
    Observation {
        ordinal,
        view,
        before,
        tap,
        after: counters(host),
    }
}

/// Promotes `session` on another thread with the gate lock held, observes
/// once the session is in the pointer (tap 0), lets the promotion finish and
/// observes again (tap 1). The lock is released and the thread joined before
/// this returns or asserts anything.
fn promote_held(
    case: &str,
    host: &Arc<Host>,
    session: &Arc<Session>,
    replaced: Option<Arc<Session>>,
) -> (Observation, Observation) {
    let generation = session.generation;
    let mut publisher = host.publisher();
    let (done, finished) = mpsc::channel();
    let gate = gate_lock();
    let writer = thread::spawn({
        let host = Arc::clone(host);
        let session = Arc::clone(session);
        move || {
            let _ = done.send(host.promote_session(&session, replaced));
        }
    });
    let installed = || {
        let pointer = host.session.load();
        pointer
            .as_deref()
            .is_some_and(|live| live.generation == generation)
    };
    let deadline = Instant::now() + BOUND;
    while !installed() && Instant::now() < deadline {
        thread::sleep(Duration::from_micros(100));
    }
    let held = installed().then(|| observe(host, &mut publisher, 0));
    drop(gate);

    assert_eq!(finished.recv_timeout(BOUND), Ok(true), "{case}: promotion");
    writer.join().unwrap();
    let held = held.unwrap_or_else(|| panic!("{case}: generation {generation} never installed"));
    let released = observe(host, &mut publisher, 1);
    eprintln!("{case}, gate lock held: {held:?}");
    eprintln!("{case}, released: {released:?}");
    (held, released)
}

/// The expected view, no tap and nothing counted.
fn assert_refused(case: &str, seen: Observation, view: View) {
    let at = format!("{case}, tap {}: {seen:?}", seen.ordinal);
    assert_eq!(seen.view, view, "{at}");
    assert!(seen.tap.is_none(), "{at}");
    assert_eq!(seen.after, seen.before, "{at}");
}

/// The expected view and a tap of its generation that published, counted
/// once.
fn assert_admitted(case: &str, seen: Observation, view: View) {
    let at = format!("{case}, tap {}: {seen:?}", seen.ordinal);
    assert_eq!(seen.view, view, "{at}");
    let (seq, taps, published, detaches) = seen.before;
    let (_, _, generation, _) = view;
    assert!(
        matches!(
            seen.tap,
            Some((tapped, reserved, Publish::Published { .. }))
                if (tapped, reserved) == (generation, seq)
        ),
        "{at}"
    );
    assert_eq!(
        seen.after,
        (seq + 1, taps + 1, published + 1, detaches),
        "{at}"
    );
}

#[test]
fn a_first_attach_is_not_reported_before_its_gate_opens() {
    let case = "first attach";
    let host = promoting_host();
    assert_eq!(view(&host), NEVER_ATTACHED);
    let first = session(&host, 1, ENOMEM);

    let (held, released) = promote_held(case, &host, &first, None);

    assert_refused(case, held, NEVER_ATTACHED);
    assert_eq!(released.before, held.after, "{case}");
    assert_admitted(case, released, FIRST_ATTACHED);
}

#[test]
fn an_attach_after_a_detach_is_not_reported_before_its_gate_opens() {
    let case = "attach after a detach";
    let host = promoting_host();
    let first = session(&host, 1, ENOMEM);
    assert!(host.promote_session(&first, None));
    assert!(host.clear_session(1));
    host.retire_session(first);
    assert_eq!(view(&host), FIRST_DETACHED);
    let second = session(&host, 2, EPERM);

    let (held, released) = promote_held(case, &host, &second, None);

    // Still the detached session, not the one on its way in.
    assert_refused(case, held, FIRST_DETACHED);
    assert_eq!(released.before, held.after, "{case}");
    assert_admitted(case, released, SECOND_ATTACHED);
}

/// A control: a replacement leaves the gate open, so the new session can be
/// tapped as soon as it is in the pointer.
#[test]
fn a_replacement_is_attached_and_tappable_at_once() {
    let case = "replacement";
    let host = promoting_host();
    let first = session(&host, 1, ENOMEM);
    assert!(host.promote_session(&first, None));
    let second = session(&host, 2, EPERM);

    let (held, released) = promote_held(case, &host, &second, Some(first));

    assert_admitted(case, held, SECOND_ATTACHED);
    assert_eq!(released.before, held.after, "{case}");
    assert_admitted(case, released, SECOND_ATTACHED);
}

/// A control: once a detach has returned, the status is detached, with that
/// session's generation and `mlock` outcome, and nothing can be tapped.
#[test]
fn a_completed_detach_is_closed_to_status_and_publisher() {
    let case = "completed detach";
    let host = promoting_host();
    let first = session(&host, 1, ENOMEM);
    assert!(host.promote_session(&first, None));
    let mut publisher = host.publisher();
    assert_admitted(case, observe(&host, &mut publisher, 0), FIRST_ATTACHED);

    assert!(host.clear_session(1));
    host.retire_session(first);
    let seen = observe(&host, &mut publisher, 1);
    eprintln!("{case}: {seen:?}");

    assert_refused(case, seen, FIRST_DETACHED);
}
