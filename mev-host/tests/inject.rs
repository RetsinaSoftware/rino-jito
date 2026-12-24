//! End-to-end and fault tests for `mevInject` inside `mev-host`.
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
    common::{Item, TestDir},
    mev_api::{
        access::Load32,
        control::{DetachReason, WELCOME_CAP_GATE, WELCOME_CAP_INJECT},
        layout::{KIND_GATE_DECISION, KIND_INJECT_REQUEST, RING_INJECT_RESULTS},
        park::WakeWord,
        wire::{
            Framing, GateDecision, GateDecisionKind, InjectRequest, InjectResult,
            KIND_INJECT_RESULT, REQ_ALL_OR_NOTHING, REQ_REQUIRE_TRIGGER, RequestStatus, TxStatus,
            encode_inject_request,
        },
    },
    mev_host::{
        DecodedInjectBatch, DecodedTxSummary, Host, InjectExecuteArgs, InjectExecutionResult,
        InjectLimits, InjectSource,
    },
    std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        },
        time::{Duration, Instant},
    },
};

struct MockTxBatch {
    txs: Vec<Vec<u8>>,
}

struct MockInjectSource {
    spin: AtomicBool,
    current_slot: AtomicU64,
    next_status: std::sync::Mutex<RequestStatus>,
    next_bank: std::sync::Mutex<(u64, u64)>,
    executed_count: AtomicU64,
    gate_decisions: std::sync::Mutex<Vec<(u64, [u8; 64], GateDecisionKind)>>,
}

impl MockInjectSource {
    fn new(slot: u64, bank_id: u64) -> Self {
        Self {
            spin: AtomicBool::new(false),
            current_slot: AtomicU64::new(slot),
            next_status: std::sync::Mutex::new(RequestStatus::Executed),
            next_bank: std::sync::Mutex::new((slot, bank_id)),
            executed_count: AtomicU64::new(0),
            gate_decisions: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn set_status(&self, status: RequestStatus) {
        *self.next_status.lock().unwrap() = status;
    }
}

impl InjectSource for MockInjectSource {
    fn should_spin(&self) -> bool {
        self.spin.load(Relaxed)
    }

    fn current_slot(&self) -> Option<u64> {
        Some(self.current_slot.load(Relaxed))
    }

    fn decode_txs(&self, txs: &[&[u8]]) -> Option<(DecodedInjectBatch, DecodedTxSummary)> {
        let mut num_signatures = 0u32;
        let mut decoded_bytes = 0u64;
        let mut copied = Vec::with_capacity(txs.len());
        for tx in txs {
            // Convention for this mock: empty slice or leading 0xFF means bad tx encoding.
            // First byte (1..=8) is the signature count for budget testing.
            let first = *tx.first()?;
            if first == 0 || first == 0xFF {
                return None;
            }
            num_signatures = num_signatures.saturating_add(u32::from(first));
            decoded_bytes = decoded_bytes.saturating_add(tx.len() as u64);
            copied.push(tx.to_vec());
        }
        Some((
            Box::new(MockTxBatch { txs: copied }),
            DecodedTxSummary {
                num_signatures,
                decoded_bytes,
            },
        ))
    }

    fn execute(
        &self,
        batch: DecodedInjectBatch,
        args: &InjectExecuteArgs<'_>,
    ) -> InjectExecutionResult {
        assert!((args.session_live)());
        let batch = batch.downcast::<MockTxBatch>().unwrap();
        self.executed_count.fetch_add(1, Relaxed);
        let status = *self.next_status.lock().unwrap();
        let bank = *self.next_bank.lock().unwrap();
        let mut tx_status = [TxStatus::NotAttempted.to_wire(); 4];
        if status == RequestStatus::Executed {
            for entry in tx_status.iter_mut().take(batch.txs.len()) {
                *entry = TxStatus::CommittedOk.to_wire();
            }
        }
        InjectExecutionResult {
            bank,
            status,
            exec_start_ns: mev_host::monotonic_ns(),
            retries: 0,
            tx_status,
        }
    }

    fn on_gate_decision(&self, slot: u64, trigger_signature: [u8; 64], decision: GateDecisionKind) {
        self.gate_decisions
            .lock()
            .unwrap()
            .push((slot, trigger_signature, decision));
    }
}

fn send_inject(
    runner: &common::Runner,
    producer: &mut mev_api::shm::InboundProducer,
    fixed: &InjectRequest,
    txs: &[&[u8]],
) {
    let mut buf = vec![0u8; 8192];
    let len = encode_inject_request(&mut buf, fixed, txs).unwrap();
    producer
        .publish(KIND_INJECT_REQUEST, 0, &buf[..len])
        .unwrap();
    if runner.control.inject_parked.load_seq_cst() != 0 {
        runner.control.inject_wake.bump();
        let _ = runner.control.inject_wake.wake(1);
    }
}

fn recv_result(ring: &mut mev_api::shm::RunnerRing) -> InjectResult {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(item) = common::drain(ring).into_iter().next() {
            match item {
                Item::Record { kind, payload, .. } => {
                    assert_eq!(kind, KIND_INJECT_RESULT);
                    return InjectResult::parse(&payload, Framing::RingPayload).unwrap();
                }
                Item::Loss { lost } => panic!("unexpected loss on ring 1: {lost}"),
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for INJECT_RESULT"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn req(request_id: u64, generation: u64, slot: u64, bank_id: u64) -> InjectRequest {
    InjectRequest {
        request_id,
        generation,
        target_slot: slot,
        target_bank_id: bank_id,
        ..InjectRequest::ZERO
    }
}

#[test]
fn inject_reject_order_and_all_four_budget_dimensions() {
    let dir = TestDir::new();
    let mut cfg = common::config(&dir);
    cfg.inject_enabled = true;
    cfg.inject = InjectLimits {
        max_requests_per_slot: 4,
        max_txs_per_slot: 4,
        max_sigs_per_slot: 5,
        max_decoded_bytes_per_slot: 200,
        ..InjectLimits::default()
    };
    let host = Host::new(cfg).unwrap();
    let source = Arc::new(MockInjectSource::new(100, 1001));
    host.set_inject_source(Some(Arc::clone(&source) as Arc<dyn InjectSource>));
    host.start_service().unwrap();
    host.start_inject().unwrap();
    host.start_accepting().unwrap();

    let runner = common::attach(&host, &dir.socket());
    assert!(runner.inject_enabled);
    assert_eq!(runner.capabilities, WELCOME_CAP_INJECT | WELCOME_CAP_GATE);
    let mut prod = runner.regions.take_inject_producer().unwrap();
    let mut res_ring = runner.ring(RING_INJECT_RESULTS);

    // 1a. Malformed wire payload (< InjectRequest::SIZE) -> 1 BAD_ENCODING (and charged).
    prod.publish(KIND_INJECT_REQUEST, 0, &[1u8; 32]).unwrap();
    let r = recv_result(&mut res_ring);
    assert_eq!(r.status(), Some(RequestStatus::BadEncoding));

    // 1b. Bad tx decode takes precedence over stale generation (1 before 2).
    send_inject(
        &runner,
        &mut prod,
        &req(1, runner.generation + 99, 100, 1001),
        &[&[0xFF, 1, 2]],
    );
    let r = recv_result(&mut res_ring);
    assert_eq!(r.status(), Some(RequestStatus::BadEncoding));
    assert_eq!(r.request_id, 1);

    // 2. Stale generation takes precedence over UNSUPPORTED (2 before 3).
    let mut stale_unsupported = req(2, runner.generation + 1, 100, 1001);
    stale_unsupported.req_flags = REQ_ALL_OR_NOTHING;
    send_inject(&runner, &mut prod, &stale_unsupported, &[&[1, 2, 3]]);
    let r = recv_result(&mut res_ring);
    assert_eq!(r.status(), Some(RequestStatus::StaleGeneration));

    // 3. ALL_OR_NOTHING and unknown req_flags -> 3 UNSUPPORTED (takes precedence over duplicate).
    let mut all_or_nothing = req(10, runner.generation, 101, 1002);
    all_or_nothing.req_flags = REQ_ALL_OR_NOTHING;
    send_inject(&runner, &mut prod, &all_or_nothing, &[&[1, 2, 3]]);
    let r = recv_result(&mut res_ring);
    assert_eq!(r.status(), Some(RequestStatus::Unsupported));

    let mut unknown_flag = req(10, runner.generation, 101, 1002);
    unknown_flag.req_flags = 1 << 7;
    send_inject(&runner, &mut prod, &unknown_flag, &[&[1, 2, 3]]);
    let r = recv_result(&mut res_ring);
    assert_eq!(r.status(), Some(RequestStatus::Unsupported));

    // Valid request with request_id = 10 on slot 102 succeeds.
    let mut ok_req = req(10, runner.generation, 102, 1003);
    ok_req.req_flags = REQ_REQUIRE_TRIGGER;
    send_inject(&runner, &mut prod, &ok_req, &[&[1, 0, 0]]);
    let r = recv_result(&mut res_ring);
    assert_eq!(r.status(), Some(RequestStatus::Executed));
    assert_eq!(r.tx(0), Some(TxStatus::CommittedOk));
    assert_eq!((r.prefix.slot, r.prefix.bank_id), (100, 1001));

    // 4. Duplicate / non-increasing request_id -> 4 DUPLICATE_REQUEST.
    send_inject(
        &runner,
        &mut prod,
        &req(10, runner.generation, 102, 1003),
        &[&[1, 0]],
    );
    assert_eq!(
        recv_result(&mut res_ring).status(),
        Some(RequestStatus::DuplicateRequest)
    );
    send_inject(
        &runner,
        &mut prod,
        &req(9, runner.generation, 102, 1003),
        &[&[1, 0]],
    );
    assert_eq!(
        recv_result(&mut res_ring).status(),
        Some(RequestStatus::DuplicateRequest)
    );

    // 5. Rate limited by signatures on slot 103 (max_sigs = 5: 3 + 3 = 6 > 5).
    send_inject(
        &runner,
        &mut prod,
        &req(20, runner.generation, 103, 1004),
        &[&[3, 0]],
    );
    assert_eq!(
        recv_result(&mut res_ring).status(),
        Some(RequestStatus::Executed)
    );
    send_inject(
        &runner,
        &mut prod,
        &req(21, runner.generation, 103, 1004),
        &[&[3, 0]],
    );
    assert_eq!(
        recv_result(&mut res_ring).status(),
        Some(RequestStatus::RateLimited)
    );

    // 5b. Rate limited by decoded bytes on slot 104 (max_bytes = 200: 150 + 60 > 200).
    let tx150 = {
        let mut v = vec![0u8; 150];
        v[0] = 1;
        v
    };
    let tx60 = {
        let mut v = vec![0u8; 60];
        v[0] = 1;
        v
    };
    send_inject(
        &runner,
        &mut prod,
        &req(22, runner.generation, 104, 1005),
        &[&tx150],
    );
    assert_eq!(
        recv_result(&mut res_ring).status(),
        Some(RequestStatus::Executed)
    );
    send_inject(
        &runner,
        &mut prod,
        &req(23, runner.generation, 104, 1005),
        &[&tx60],
    );
    assert_eq!(
        recv_result(&mut res_ring).status(),
        Some(RequestStatus::RateLimited)
    );

    // 5c. Malformed / rejected requests on slot 100 were charged too:
    // Slot 100 already had 3 rejected requests (1a, 1b, 2), so 1 valid succeeds and 2nd is rate limited.
    send_inject(
        &runner,
        &mut prod,
        &req(24, runner.generation, 100, 1001),
        &[&[1, 0]],
    );
    assert_eq!(
        recv_result(&mut res_ring).status(),
        Some(RequestStatus::Executed)
    );
    send_inject(
        &runner,
        &mut prod,
        &req(25, runner.generation, 100, 1001),
        &[&[1, 0]],
    );
    assert_eq!(
        recv_result(&mut res_ring).status(),
        Some(RequestStatus::RateLimited)
    );

    let totals = host.inject_totals();
    assert_eq!(totals.executed(), 4);
    assert_eq!(totals.status_count(RequestStatus::BadEncoding), 2);
    assert_eq!(totals.status_count(RequestStatus::StaleGeneration), 1);
    assert_eq!(totals.status_count(RequestStatus::Unsupported), 2);
    assert_eq!(totals.status_count(RequestStatus::DuplicateRequest), 2);
    assert_eq!(totals.status_count(RequestStatus::RateLimited), 3);

    host.request_shutdown();
    host.join();
}

#[test]
fn per_slot_budget_is_not_reset_by_reattach() {
    let dir = TestDir::new();
    let mut cfg = common::config(&dir);
    cfg.inject_enabled = true;
    cfg.inject = InjectLimits::from_max_injects_per_slot(2);
    let host = Host::new(cfg).unwrap();
    let source = Arc::new(MockInjectSource::new(50, 500));
    host.set_inject_source(Some(Arc::clone(&source) as Arc<dyn InjectSource>));
    host.start_service().unwrap();
    host.start_inject().unwrap();
    host.start_accepting().unwrap();

    // Session 1 uses the entire budget of slot 50 (2 requests).
    let runner1 = common::attach(&host, &dir.socket());
    let mut prod1 = runner1.regions.take_inject_producer().unwrap();
    let mut res1 = runner1.ring(RING_INJECT_RESULTS);
    send_inject(
        &runner1,
        &mut prod1,
        &req(1, runner1.generation, 50, 500),
        &[&[1, 0]],
    );
    assert_eq!(
        recv_result(&mut res1).status(),
        Some(RequestStatus::Executed)
    );
    send_inject(
        &runner1,
        &mut prod1,
        &req(2, runner1.generation, 50, 500),
        &[&[1, 0]],
    );
    assert_eq!(
        recv_result(&mut res1).status(),
        Some(RequestStatus::Executed)
    );
    drop(prod1);
    drop(res1);
    drop(runner1);

    // Wait for disconnect, then re-attach session 2.
    common::wait_until("detach after drop", || !host.status().attached);
    let runner2 = common::attach(&host, &dir.socket());
    assert!(runner2.generation > 1);
    let mut prod2 = runner2.regions.take_inject_producer().unwrap();
    let mut res2 = runner2.ring(RING_INJECT_RESULTS);

    // Request id 1 is accepted for generation 2 (id tracker resets per generation),
    // but slot 50's budget MUST NOT have reset -> RATE_LIMITED!
    send_inject(
        &runner2,
        &mut prod2,
        &req(1, runner2.generation, 50, 500),
        &[&[1, 0]],
    );
    assert_eq!(
        recv_result(&mut res2).status(),
        Some(RequestStatus::RateLimited)
    );

    // Slot 51 still has fresh budget.
    send_inject(
        &runner2,
        &mut prod2,
        &req(2, runner2.generation, 51, 501),
        &[&[1, 0]],
    );
    assert_eq!(
        recv_result(&mut res2).status(),
        Some(RequestStatus::Executed)
    );

    host.request_shutdown();
    host.join();
}

#[test]
fn more_than_64_bad_requests_in_one_second_detaches_session() {
    let dir = TestDir::new();
    let mut cfg = common::config(&dir);
    cfg.inject_enabled = true;
    // High slot budget so bad-request detach threshold (64) is hit without rate-limiting.
    cfg.inject = InjectLimits::from_max_injects_per_slot(256);
    let host = Host::new(cfg).unwrap();
    let source = Arc::new(MockInjectSource::new(70, 700));
    host.set_inject_source(Some(Arc::clone(&source) as Arc<dyn InjectSource>));
    host.start_service().unwrap();
    host.start_inject().unwrap();
    host.start_accepting().unwrap();

    let mut runner = common::attach(&host, &dir.socket());
    let mut prod = runner.regions.take_inject_producer().unwrap();
    let mut res_ring = runner.ring(RING_INJECT_RESULTS);

    // Mix codes 1 (BadEncoding), 2 (StaleGeneration), and 10 (SigVerify): 64 stay attached.
    for i in 1..=21u64 {
        send_inject(
            &runner,
            &mut prod,
            &req(i, runner.generation, 70, 700),
            &[&[0xFF]],
        );
        assert_eq!(
            recv_result(&mut res_ring).status(),
            Some(RequestStatus::BadEncoding)
        );
    }
    for i in 22..=42u64 {
        send_inject(
            &runner,
            &mut prod,
            &req(i, runner.generation + 5, 70, 700),
            &[&[1]],
        );
        assert_eq!(
            recv_result(&mut res_ring).status(),
            Some(RequestStatus::StaleGeneration)
        );
    }
    source.set_status(RequestStatus::SigVerify);
    for i in 43..=64u64 {
        send_inject(
            &runner,
            &mut prod,
            &req(i, runner.generation, 70, 700),
            &[&[1]],
        );
        assert_eq!(
            recv_result(&mut res_ring).status(),
            Some(RequestStatus::SigVerify)
        );
    }
    assert!(host.status().attached, "64 bad requests must not detach");

    // 65th bad request within 1 s publishes its result and detaches the session.
    send_inject(
        &runner,
        &mut prod,
        &req(65, runner.generation, 70, 700),
        &[&[1]],
    );
    assert_eq!(
        recv_result(&mut res_ring).status(),
        Some(RequestStatus::SigVerify)
    );

    let reason = runner.detach_reason();
    assert_eq!(reason, Some(DetachReason::ProtocolFault));
    assert_eq!(host.inject_totals().bad_request_detaches, 1);

    host.request_shutdown();
    host.join();
}

#[test]
fn unknown_ring_kind_triggers_immediate_protocol_fault_detach() {
    let dir = TestDir::new();
    let mut cfg = common::config(&dir);
    cfg.inject_enabled = true;
    let host = Host::new(cfg).unwrap();
    host.start_service().unwrap();
    host.start_inject().unwrap();
    host.start_accepting().unwrap();

    let mut runner = common::attach(&host, &dir.socket());
    let mut prod = runner.regions.take_inject_producer().unwrap();

    // Kind 3 is unknown on the inject ring -> immediate protocol fault detach.
    prod.publish(3, 0, &[0u8; 16]).unwrap();
    if runner.control.inject_parked.load_seq_cst() != 0 {
        runner.control.inject_wake.bump();
        let _ = runner.control.inject_wake.wake(1);
    }

    let reason = runner.detach_reason();
    assert_eq!(reason, Some(DetachReason::ProtocolFault));
    assert_eq!(host.inject_totals().protocol_faults, 1);

    host.request_shutdown();
    host.join();
}

#[test]
fn inject_disabled_cleanly_rejects_and_parks() {
    let dir = TestDir::new();
    let cfg = common::config(&dir);
    assert!(!cfg.inject_enabled);
    let host = Host::new(cfg).unwrap();
    host.start_service().unwrap();
    host.start_inject().unwrap();
    host.start_accepting().unwrap();

    let runner = common::attach(&host, &dir.socket());
    assert!(!runner.inject_enabled);
    assert_eq!(runner.capabilities, 0);
    // When disabled, mevInject parks instead of spinning.
    common::wait_until("mevInject parked", || {
        runner.control.inject_parked.load_seq_cst() != 0
    });

    let mut prod = runner.regions.take_inject_producer().unwrap();
    let mut res_ring = runner.ring(RING_INJECT_RESULTS);
    send_inject(
        &runner,
        &mut prod,
        &req(1, runner.generation, 10, 100),
        &[&[1, 2, 3]],
    );
    let r = recv_result(&mut res_ring);
    assert_eq!(r.status(), Some(RequestStatus::Unsupported));
    assert_eq!(r.request_id, 1);

    host.request_shutdown();
    host.join();
}

#[test]
fn gate_decision_forwards_without_result_or_budget_charge_and_rejects_malformed() {
    let dir = TestDir::new();
    let mut cfg = common::config(&dir);
    cfg.inject_enabled = true;
    cfg.inject = InjectLimits {
        max_requests_per_slot: 1,
        max_txs_per_slot: 1,
        max_sigs_per_slot: 2,
        max_decoded_bytes_per_slot: 100,
        ..InjectLimits::default()
    };
    let host = Host::new(cfg).unwrap();
    let source = Arc::new(MockInjectSource::new(100, 1001));
    host.set_inject_source(Some(Arc::clone(&source) as Arc<dyn InjectSource>));
    host.start_service().unwrap();
    host.start_inject().unwrap();
    host.start_accepting().unwrap();

    let mut runner = common::attach(&host, &dir.socket());
    assert!(host.active_session_gate_capable());
    assert_eq!(runner.capabilities, WELCOME_CAP_INJECT | WELCOME_CAP_GATE);
    let mut prod = runner.regions.take_inject_producer().unwrap();
    let mut res_ring = runner.ring(RING_INJECT_RESULTS);

    let sig_a = [0xAAu8; 64];
    let sig_b = [0xBBu8; 64];
    for (slot, sig, kind) in [
        (100, sig_a, GateDecisionKind::PendingBuild),
        (100, sig_b, GateDecisionKind::DoneNoArb),
    ] {
        let mut buf = [0u8; GateDecision::SIZE];
        let rec = GateDecision::new(runner.generation, slot, sig, kind);
        let n = rec.encode(&mut buf).unwrap();
        prod.publish(KIND_GATE_DECISION, 0, &buf[..n]).unwrap();
        if runner.control.inject_parked.load_seq_cst() != 0 {
            runner.control.inject_wake.bump();
            let _ = runner.control.inject_wake.wake(1);
        }
    }

    // Stale generation GateDecision is silently ignored.
    let mut stale_buf = [0u8; GateDecision::SIZE];
    let stale = GateDecision::new(
        runner.generation + 99,
        100,
        [0xCC; 64],
        GateDecisionKind::DoneNoArb,
    );
    let n = stale.encode(&mut stale_buf).unwrap();
    prod.publish(KIND_GATE_DECISION, 0, &stale_buf[..n])
        .unwrap();
    if runner.control.inject_parked.load_seq_cst() != 0 {
        runner.control.inject_wake.bump();
        let _ = runner.control.inject_wake.wake(1);
    }

    common::wait_until("two gate decisions delivered", || {
        source.gate_decisions.lock().unwrap().len() == 2
    });
    assert_eq!(
        *source.gate_decisions.lock().unwrap(),
        vec![
            (100, sig_a, GateDecisionKind::PendingBuild),
            (100, sig_b, GateDecisionKind::DoneNoArb),
        ]
    );

    // GateDecision neither consumes inject slot budget nor emits INJECT_RESULT:
    // the 1-request slot budget still admits a normal InjectRequest next.
    send_inject(
        &runner,
        &mut prod,
        &req(1, runner.generation, 100, 1001),
        &[&[1, 2, 3]],
    );
    let r = recv_result(&mut res_ring);
    assert_eq!(r.status(), Some(RequestStatus::Executed));
    assert_eq!(r.request_id, 1);
    assert_eq!(host.inject_totals().received, 1);

    // Malformed GateDecision (invalid decision byte 99) causes protocol fault detach.
    let mut bad_buf = [0u8; GateDecision::SIZE];
    let mut bad = GateDecision::new(
        runner.generation,
        100,
        [0xDD; 64],
        GateDecisionKind::DoneNoArb,
    );
    bad.decision = 99;
    let n = bad.encode(&mut bad_buf).unwrap();
    prod.publish(KIND_GATE_DECISION, 0, &bad_buf[..n]).unwrap();
    if runner.control.inject_parked.load_seq_cst() != 0 {
        runner.control.inject_wake.bump();
        let _ = runner.control.inject_wake.wake(1);
    }
    assert_eq!(runner.detach_reason(), Some(DetachReason::ProtocolFault));
    assert_eq!(host.inject_totals().protocol_faults, 1);

    host.request_shutdown();
    host.join();
}

#[test]
fn detach_listener_and_with_active_filter_track_session_lifecycle() {
    let dir = TestDir::new();
    let mut cfg = common::config(&dir);
    cfg.inject_enabled = true;
    let host = Host::new(cfg).unwrap();
    let detaches = Arc::new(AtomicU64::new(0));
    let detaches_clone = Arc::clone(&detaches);
    host.set_detach_listener(Some(Arc::new(move || {
        detaches_clone.fetch_add(1, Relaxed);
    })));
    host.start_service().unwrap();
    host.start_accepting().unwrap();

    assert!(host.with_active_filter(|f| f.is_subscribed()).is_none());
    assert!(!host.active_session_gate_capable());

    let mut runner = common::attach(&host, &dir.socket());
    assert!(host.active_session_gate_capable());
    assert_eq!(host.with_active_filter(|f| f.is_subscribed()), Some(false));

    let prog = [0x55u8; 32];
    runner.subscribe_with(1, 0, u32::MAX, &[prog], &[]);
    common::wait_until("subscription active in filter", || {
        host.with_active_filter(|f| f.is_subscribed() && f.is_owner_program(&prog)) == Some(true)
    });

    // Administrative detach fires the detach listener immediately.
    assert!(host.request_detach());
    assert_eq!(runner.detach_reason(), Some(DetachReason::Administrative));
    common::wait_until("detach listener invoked", || detaches.load(Relaxed) >= 1);
    assert!(host.with_active_filter(|f| f.is_subscribed()).is_none());
    assert!(!host.active_session_gate_capable());

    host.request_shutdown();
    host.join();
}
