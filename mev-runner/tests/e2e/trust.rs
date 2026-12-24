//! Trust evidence through the real runner and the real placeholder (design
//! 18.2, 19.3), on a fake validator: what the module reports after a
//! cause-3 loss on a live session, and after an attach in which a bank is
//! seen only frozen and rooted, never created. The fake validator answers
//! no query, so the placeholder can never re-read: both cases must stay
//! unsettled, with every counter showing why.

use {
    super::{placeholder_sets, read_subscription, terminate_cleanly, wait_drained},
    crate::{
        harness::{K, Listener, POOL_A, RunnerArgs, TempDir, Validator, attach},
        records::{self, BANK},
    },
    mev_api::{
        layout::{RING_EVENTS, RING_STATUS},
        wire::{
            BankEventKind, KIND_BANK_EVENT, KIND_BANK_STATUS, KIND_BANKS_REPLY,
            KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT,
        },
    },
};

/// Contention drops added on the live session.
const CONTENTION_DROPS: u64 = 2;

fn has(line: &str, fields: &[&str]) -> bool {
    fields.iter().all(|field| line.contains(field))
}

/// `dropped_events_contention` raised while the session is live: the runner
/// synthesises one `LOSS` cause 3 on ring 3; the placeholder counts it once,
/// under the joint scope and not as topology or accounts, and the tree it
/// trusted before is now untrusted, with no way to recover while queries
/// are closed.
#[test]
fn a_contention_loss_on_a_live_session_is_one_joint_loss() {
    let dir = TempDir::new("cause3");
    let listener = Listener::bind(&dir);
    let mut validator = Validator::new();
    let mut session = validator.session(1);
    let args = RunnerArgs::placeholder("park:100", &placeholder_sets());
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
    validator.activate(&session);
    let sub_version = read_subscription(&mut peer, 1);
    validator.put(
        &mut session,
        RING_EVENTS,
        KIND_SUBSCRIPTION_ACTIVE,
        &records::subscription_active(sub_version),
    );
    validator.put(&mut session, K, KIND_BANKS_REPLY, &records::banks_reply(1));
    validator.put(
        &mut session,
        RING_EVENTS,
        KIND_BANK_EVENT,
        &records::bank_created(),
    );
    wait_drained(&mut runner, &validator, &session);
    runner.wait_for_line("a report of the trusted tree", |line| {
        has(
            line,
            &["placeholder: state ", " tree_trusted=1 ", " trusted=0 "],
        )
    });

    validator.add_dropped_contention(CONTENTION_DROPS);
    validator.wake(&session);
    let loss = runner.wait_for_line("the joint loss in the report", |line| {
        has(line, &["placeholder: loss ", " topology_and_accounts=1"])
    });
    assert!(
        has(
            &loss,
            &[
                " topology=0 ",
                " metrics=0 ",
                " accounts=0 ",
                " replies=0 ",
                " accounts_or_replies=0 ",
                &format!(" lost={CONTENTION_DROPS} "),
            ]
        ),
        "{loss}"
    );
    runner.wait_for_line("the damaged tree in the report", |line| {
        has(
            line,
            &["placeholder: state ", " tree_trusted=0 ", " trusted=0 "],
        )
    });
    // An account delta after the loss is delivered, and repairs nothing:
    // the next report after it still shows both gauges at 0.
    validator.put(&mut session, POOL_A, KIND_TX_COMMIT, &records::tx_commit(7));
    wait_drained(&mut runner, &validator, &session);
    let lines = runner.wait_lines("a report after the account delta", |lines| {
        lines
            .iter()
            .position(|line| has(line, &["placeholder: up=", " tx_commit=1 "]))
            .is_some_and(|at| {
                lines[at..]
                    .iter()
                    .any(|line| line.contains("placeholder: state "))
            })
    });
    let at = lines
        .iter()
        .position(|line| has(line, &["placeholder: up=", " tx_commit=1 "]))
        .unwrap();
    let state = lines[at..]
        .iter()
        .find(|line| line.contains("placeholder: state "))
        .unwrap();
    assert!(has(state, &[" tree_trusted=0 ", " trusted=0 "]), "{state}");
    session.assert_inbound_traffic();
    terminate_cleanly(&mut runner, &mut peer, 1);

    let stats = runner.line_starting("mev-runner stats:");
    for wanted in [
        "losses=[gap:0 no_ring:0 contention:1 overrun:0 other:0]".to_string(),
        format!("ring_losses=[3:events=1,lost={CONTENTION_DROPS},unknown=0]"),
        "completed_losses=1 ".to_string(),
        "kinds=[1:1 7:1 8:1 9:1 10:1]".to_string(),
    ] {
        assert!(stats.contains(&wanted), "missing {wanted:?} in {stats}");
    }
    let summary = runner.line_starting("placeholder: final ");
    assert!(
        has(&summary, &[" loss_events=1 ", " queries_unavailable=0"]),
        "{summary}"
    );
}

/// After attach, a bank is seen only in `frozen` and `rooted` events, a
/// status and a commit: no `created` event, no `GetBanks` answer. Every
/// record is delivered and parsed; the bank is tracked (as the root), but
/// the mirror stays unsettled and nothing is trusted.
#[test]
fn a_bank_seen_without_its_created_event_gives_no_trust() {
    let dir = TempDir::new("nocreate");
    let listener = Listener::bind(&dir);
    let mut validator = Validator::new();
    let mut session = validator.session(1);
    let args = RunnerArgs::placeholder("park:100", &placeholder_sets());
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
    validator.activate(&session);
    let sub_version = read_subscription(&mut peer, 1);
    let no_parent = (0, 0);
    validator.put(
        &mut session,
        RING_EVENTS,
        KIND_SUBSCRIPTION_ACTIVE,
        &records::subscription_active(sub_version),
    );
    validator.put(
        &mut session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    validator.put(&mut session, POOL_A, KIND_TX_COMMIT, &records::tx_commit(1));
    for kind in [BankEventKind::Frozen, BankEventKind::Rooted] {
        let event = records::bank_event(kind, BANK, no_parent);
        validator.put(&mut session, RING_EVENTS, KIND_BANK_EVENT, &event);
    }
    validator.wake(&session);
    wait_drained(&mut runner, &validator, &session);
    runner.wait_for_line("every record in the report", |line| {
        has(
            line,
            &[
                "placeholder: up=",
                " bank_status=1 ",
                " tx_commit=1 ",
                " bank_event=2 ",
                " subscription_active=1 ",
            ],
        ) && line.ends_with(" parse_errors=0")
    });
    runner.wait_for_line("an unsettled mirror holding the bank", |line| {
        has(line, &["placeholder: state ", " trusted=0 ", " banks=1 "])
    });
    terminate_cleanly(&mut runner, &mut peer, 1);
    let summary = runner.line_starting("placeholder: final ");
    assert!(
        has(
            &summary,
            &[
                " loss_events=0 ",
                " commit_seq_regressions=0 ",
                " queries_unavailable=0"
            ]
        ),
        "{summary}"
    );
}
