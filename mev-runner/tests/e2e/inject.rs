//! End-to-end `Host::inject` tests through the real `mev-runner` binary,
//! `mev-probe-module`, and `mev-host`'s `mevInject` worker (protocol 1.5
//! `Welcome.capabilities` + ABI 1.1 `MevHost.capabilities`).

use {
    super::{
        EXIT_CLEAN, EXIT_PROTOCOL, Listener, Peer, Runner, RunnerArgs, TempDir, Validator,
        harness::{SOCKET_NAME, layout_config, limits},
        wait_until,
    },
    mev_api::{
        abi::{FEED_VERSION, mev_version},
        control::{FRAME_HEADER_BYTES, WELCOME_CAP_INJECT},
        wire::{BankStatus, FeedPrefix, GateDecisionKind, LeaderState, RequestStatus, TxStatus},
    },
    mev_host::{
        DecodedInjectBatch, DecodedTxSummary, Host, HostConfig, InjectExecuteArgs,
        InjectExecutionResult, InjectSource, StatusSource, monotonic_ns,
    },
    std::sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

struct CapturedBatch {
    txs: Vec<Vec<u8>>,
}

struct MockInject {
    slot: u64,
    bank_id: u64,
    executed: AtomicU64,
    received: Mutex<Vec<Vec<u8>>>,
    gate_decisions: Mutex<Vec<(u64, [u8; 64], GateDecisionKind)>>,
}

impl MockInject {
    fn new(slot: u64, bank_id: u64) -> Self {
        Self {
            slot,
            bank_id,
            executed: AtomicU64::new(0),
            received: Mutex::new(Vec::new()),
            gate_decisions: Mutex::new(Vec::new()),
        }
    }
}

impl InjectSource for MockInject {
    fn should_spin(&self) -> bool {
        false
    }

    fn current_slot(&self) -> Option<u64> {
        Some(self.slot)
    }

    fn decode_txs(&self, txs: &[&[u8]]) -> Option<(DecodedInjectBatch, DecodedTxSummary)> {
        let mut copied = Vec::with_capacity(txs.len());
        let mut decoded_bytes = 0u64;
        for tx in txs {
            if tx.is_empty() {
                return None;
            }
            decoded_bytes += tx.len() as u64;
            copied.push(tx.to_vec());
        }
        Some((
            Box::new(CapturedBatch { txs: copied }),
            DecodedTxSummary {
                num_signatures: txs.len() as u32,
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
        let batch = batch.downcast::<CapturedBatch>().unwrap();
        self.executed.fetch_add(1, Ordering::Relaxed);
        let mut tx_status = [TxStatus::NotAttempted.to_wire(); 4];
        for (idx, tx) in batch.txs.into_iter().enumerate() {
            if idx < tx_status.len() {
                tx_status[idx] = TxStatus::CommittedOk.to_wire();
            }
            self.received.lock().unwrap().push(tx);
        }
        InjectExecutionResult {
            bank: (self.slot, self.bank_id),
            status: RequestStatus::Executed,
            exec_start_ns: monotonic_ns(),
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

struct ActiveLeaderStatus {
    slot: u64,
    bank_id: u64,
}

impl StatusSource for ActiveLeaderStatus {
    fn bank_status(&self) -> Option<BankStatus> {
        Some(BankStatus {
            prefix: FeedPrefix {
                slot: self.slot,
                bank_id: self.bank_id,
                ..FeedPrefix::ZERO
            },
            parent_slot: self.slot - 1,
            root_slot: self.slot - 1,
            tick_height: (monotonic_ns() / 10_000_000) % 32,
            max_tick_height: 64,
            leader_state: LeaderState::LeaderBankActive.to_wire(),
            ..BankStatus::ZERO
        })
    }
}

#[test]
fn inject_disabled_advertises_zero_capabilities_and_returns_unavailable() {
    let dir = TempDir::new("inj-off");
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let mut config = HostConfig::new(dir.path().join(SOCKET_NAME));
    config.layout = layout_config();
    config.limits = limits();
    config.inject_enabled = false;
    let socket = config.socket_path.clone();
    let host = Arc::new(Host::new(config).unwrap());
    let source = Arc::new(MockInject::new(100, 1001));
    host.set_inject_source(Some(Arc::clone(&source) as Arc<dyn InjectSource>));
    host.set_status_source(Some(Arc::new(ActiveLeaderStatus {
        slot: 100,
        bank_id: 1001,
    })));
    host.start_service().unwrap();
    host.start_inject().unwrap();
    host.start_accepting().unwrap();

    let sets = vec![format!("inject_out_dir={}", out_dir.display())];
    let args = RunnerArgs::probe("spin", &sets);
    let mut runner = Runner::spawn(&socket, &args);

    wait_until(Some(&mut runner), "probe to record host_caps", || {
        out_dir.join("host_caps").exists()
            && out_dir.join("inject_disabled_call").exists()
            && out_dir.join("gate_disabled_call").exists()
    });
    let caps = std::fs::read_to_string(out_dir.join("host_caps")).unwrap();
    assert_eq!(
        caps.trim(),
        "size=120 abi_version=0x00010002 capabilities=0x0 inject_enabled=0 gate_enabled=0"
    );
    let disabled = std::fs::read_to_string(out_dir.join("inject_disabled_call")).unwrap();
    assert_eq!(disabled.trim(), "result=Err(Unavailable)");
    let gate_disabled = std::fs::read_to_string(out_dir.join("gate_disabled_call")).unwrap();
    assert_eq!(gate_disabled.trim(), "result=Err(Unavailable)");
    assert_eq!(source.executed.load(Ordering::Relaxed), 0);

    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    wait_until(None, "host detach", || !host.status().attached);
    host.shutdown();
}

#[test]
fn protocol_1_4_validator_advertises_zero_capabilities_and_returns_unavailable() {
    let dir = TempDir::new("inj-v14");
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let validator = Validator::new();
    let listener = Listener::bind(&dir);
    let session = validator.session(1);

    let sets = vec![format!("inject_out_dir={}", out_dir.display())];
    let args = RunnerArgs::probe("spin", &sets);
    let mut runner = Runner::spawn(&listener.path, &args);
    let mut peer = listener.accept(&mut runner);
    peer.read_hello(runner.pid());

    let welcome =
        Peer::welcome_bytes_as(&validator, &session, mev_version(1, 4), FEED_VERSION, 9, 0);
    peer.send_welcome_bytes(&validator, &session, &welcome);

    runner.wait_for_line("protocol 1.4 negotiation", |line| {
        line.contains("runs protocol 1.4 (validator 1.4)")
    });
    wait_until(Some(&mut runner), "probe to record 1.4 host_caps", || {
        out_dir.join("host_caps").exists()
            && out_dir.join("inject_disabled_call").exists()
            && out_dir.join("gate_disabled_call").exists()
    });
    let caps = std::fs::read_to_string(out_dir.join("host_caps")).unwrap();
    assert_eq!(
        caps.trim(),
        "size=120 abi_version=0x00010002 capabilities=0x0 inject_enabled=0 gate_enabled=0"
    );
    let disabled = std::fs::read_to_string(out_dir.join("inject_disabled_call")).unwrap();
    assert_eq!(disabled.trim(), "result=Err(Unavailable)");
    let gate_disabled = std::fs::read_to_string(out_dir.join("gate_disabled_call")).unwrap();
    assert_eq!(gate_disabled.trim(), "result=Err(Unavailable)");

    validator.activate(&session);
    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
}

#[test]
fn protocol_1_5_validator_advertises_inject_without_gate_and_gate_decision_returns_unavailable() {
    let dir = TempDir::new("inj-v15");
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let validator = Validator::new();
    let listener = Listener::bind(&dir);
    let session = validator.session(1);

    let sets = vec![format!("inject_out_dir={}", out_dir.display())];
    let args = RunnerArgs::probe("spin", &sets);
    let mut runner = Runner::spawn(&listener.path, &args);
    let mut peer = listener.accept(&mut runner);
    peer.read_hello(runner.pid());

    let mut welcome =
        Peer::welcome_bytes_as(&validator, &session, mev_version(1, 5), FEED_VERSION, 9, 0);
    let cap_at = FRAME_HEADER_BYTES + 220;
    welcome[cap_at..cap_at + 4].copy_from_slice(&WELCOME_CAP_INJECT.to_le_bytes());
    peer.send_welcome_bytes(&validator, &session, &welcome);

    runner.wait_for_line("protocol 1.5 negotiation", |line| {
        line.contains("runs protocol 1.5 (validator 1.5)")
    });
    wait_until(Some(&mut runner), "probe to record 1.5 host_caps", || {
        out_dir.join("host_caps").exists() && out_dir.join("gate_disabled_call").exists()
    });
    let caps = std::fs::read_to_string(out_dir.join("host_caps")).unwrap();
    assert_eq!(
        caps.trim(),
        "size=120 abi_version=0x00010002 capabilities=0x1 inject_enabled=1 gate_enabled=0"
    );
    let gate_disabled = std::fs::read_to_string(out_dir.join("gate_disabled_call")).unwrap();
    assert_eq!(gate_disabled.trim(), "result=Err(Unavailable)");

    validator.activate(&session);
    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
}

#[test]
fn protocol_1_5_unknown_capability_bits_rejected_as_protocol_error() {
    let dir = TempDir::new("inj-bad");
    let validator = Validator::new();
    let listener = Listener::bind(&dir);
    let session = validator.session(1);

    let args = RunnerArgs::probe("spin", &[]);
    let mut runner = Runner::spawn(&listener.path, &args);
    let mut peer = listener.accept(&mut runner);
    peer.read_hello(runner.pid());

    let mut welcome = Peer::welcome_bytes(&validator, &session);
    // Offset 220 inside the Welcome payload is `capabilities: u32`.
    let cap_at = FRAME_HEADER_BYTES + 220;
    welcome[cap_at..cap_at + 4].copy_from_slice(&0x0000_0080u32.to_le_bytes());
    peer.send_welcome_bytes(&validator, &session, &welcome);

    assert_eq!(runner.wait_exit(), EXIT_PROTOCOL);
}

#[test]
fn inject_enabled_round_trips_through_real_mev_runner_to_mev_host() {
    let dir = TempDir::new("inj-on");
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let tx_file = dir.path().join("tx.bin");
    let expected_tx = vec![0x42, 0x13, 0x37, 0x99, 0xAB, 0xCD];
    std::fs::write(&tx_file, &expected_tx).unwrap();

    let mut config = HostConfig::new(dir.path().join(SOCKET_NAME));
    config.layout = layout_config();
    config.limits = limits();
    config.inject_enabled = true;
    let socket = config.socket_path.clone();
    let host = Arc::new(Host::new(config).unwrap());
    let source = Arc::new(MockInject::new(100, 1001));
    host.set_inject_source(Some(Arc::clone(&source) as Arc<dyn InjectSource>));
    host.set_status_source(Some(Arc::new(ActiveLeaderStatus {
        slot: 100,
        bank_id: 1001,
    })));
    host.start_service().unwrap();
    host.start_inject().unwrap();
    host.start_accepting().unwrap();

    let sets = vec![
        format!("inject_out_dir={}", out_dir.display()),
        format!("inject_tx_file={}", tx_file.display()),
        String::from("gate_decision_sig_byte=77"),
    ];
    let args = RunnerArgs::probe("spin", &sets);
    let mut runner = Runner::spawn(&socket, &args);

    wait_until(
        Some(&mut runner),
        "probe to receive Executed INJECT_RESULT and deliver GateDecision",
        || {
            out_dir.join("inject_result").exists()
                && out_dir.join("gate_decision_sent").exists()
                && !source.gate_decisions.lock().unwrap().is_empty()
        },
    );
    let caps = std::fs::read_to_string(out_dir.join("host_caps")).unwrap();
    assert_eq!(
        caps.trim(),
        "size=120 abi_version=0x00010002 capabilities=0x3 inject_enabled=1 gate_enabled=1"
    );
    let sent = std::fs::read_to_string(out_dir.join("inject_sent")).unwrap();
    assert_eq!(sent.trim(), "request_id=1 slot=100 bank_id=1001");
    let gd_sent = std::fs::read_to_string(out_dir.join("gate_decision_sent")).unwrap();
    assert_eq!(gd_sent.trim(), "slot=100 result=Ok(())");
    assert_eq!(
        *source.gate_decisions.lock().unwrap(),
        vec![(100, [77u8; 64], GateDecisionKind::DoneNoArb)]
    );
    let result = std::fs::read_to_string(out_dir.join("inject_result")).unwrap();
    assert_eq!(
        result.trim(),
        "request_id=1 status=Some(Executed) slot=100 bank_id=1001 tx0=Some(CommittedOk)"
    );
    assert_eq!(source.executed.load(Ordering::Relaxed), 1);
    assert_eq!(*source.received.lock().unwrap(), vec![expected_tx]);

    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    wait_until(None, "host detach", || !host.status().attached);
    host.shutdown();
}
