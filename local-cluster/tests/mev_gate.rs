//! End-to-end `LocalCluster` tests for WP7 bounded market gate, intrabatch
//! split, `GateDecision` fast-release, runtime `setMevGate` toggling, and
//! ABI `1.1` / protocol `1.5` backward compatibility.
#![cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use {
    mev_api::{
        abi::mev_version,
        access::{Load32, Store64},
        control::{
            Frame, Hello, PROTOCOL_MAJOR, WELCOME_CAP_INJECT, encode_subscribe_frame, parse_header,
            subscribe_frame_len,
        },
        epoch::FeedPoll,
        layout::{
            FIRST_POOL_RING, KIND_GATE_DECISION, KIND_INJECT_REQUEST, RING_EVENTS,
            RING_INJECT_RESULTS, RING_STATUS,
        },
        park::WakeWord,
        shm::{InboundProducer, RunnerControl, RunnerRegions, RunnerRing},
        wire::{
            BankStatus, FeedRecord, Framing, GateDecision, GateDecisionKind, InjectRequest,
            InjectResult, KIND_BANK_STATUS, KIND_INJECT_RESULT, KIND_SUBSCRIPTION_ACTIVE,
            KIND_TX_COMMIT, LeaderState as WireLeaderState, REQ_REQUIRE_TRIGGER, RequestStatus,
            SUB_FULL_WRITE_SET, SubscribeHeader, TX_ORIGIN_MASK, TxStatus, encode_inject_request,
        },
    },
    nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg},
    serial_test::serial,
    solana_commitment_config::CommitmentConfig,
    solana_core::{
        mev::{self, MevConfig, MevGateConfig, MevGateUpdate, ORIGIN_MEV_INJECT},
        validator::ValidatorConfig,
    },
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_local_cluster::{
        cluster::Cluster,
        local_cluster::{ClusterConfig, LocalCluster},
        validator_configs::make_identical_validator_configs,
    },
    solana_message::Message,
    solana_net_utils::SocketAddrSpace,
    solana_pubkey::Pubkey,
    solana_rpc_client_api::config::RpcSendTransactionConfig,
    solana_signer::Signer,
    solana_system_interface::instruction as system_instruction,
    solana_system_transaction::transfer,
    solana_transaction::{Transaction, versioned::VersionedTransaction},
    std::{
        io::{IoSliceMut, Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
            unix::{fs::DirBuilderExt, net::UnixStream},
        },
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        thread,
        time::{Duration, Instant},
    },
};

const NODE_STAKE: u64 = 10 * 1_000_000_000;
const FEED_RINGS: u32 = 16;
const FEED_RING_BYTES: u64 = 2 << 20;

struct SocketDir(PathBuf);

impl SocketDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mev-gate-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("mev.sock")
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct TxCommitSample {
    slot: u64,
    bank_id: u64,
    commit_seq: u64,
    tx_index: u32,
    err_code: u32,
    origin: u8,
    signature: [u8; 64],
}

struct LiveRunner {
    stream: UnixStream,
    generation: u64,
    welcome_capabilities: u32,
    welcome_inject_enabled: bool,
    welcome_gate_enabled: bool,
    _regions: RunnerRegions,
    control: RunnerControl,
    prod: InboundProducer,
    status_ring: RunnerRing,
    res_ring: RunnerRing,
    events_ring: RunnerRing,
    pools: Vec<RunnerRing>,
    beats: u64,
    next_req_id: u64,
}

fn read_first(stream: &mut UnixStream) -> (Vec<u8>, Vec<OwnedFd>) {
    let mut header = [0u8; 8];
    let mut cmsg = nix::cmsg_space!([RawFd; 2]);
    let (read, raw_fds) = {
        let mut iov = [IoSliceMut::new(&mut header)];
        let message = recvmsg::<()>(
            stream.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .unwrap();
        let mut raw_fds = Vec::new();
        for control in message.cmsgs().unwrap() {
            if let ControlMessageOwned::ScmRights(fds) = control {
                raw_fds.extend(fds);
            }
        }
        (message.bytes, raw_fds)
    };
    let fds = raw_fds
        .into_iter()
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
        .collect();
    assert!(read > 0, "control socket closed during handshake");
    if read < 8 {
        stream.read_exact(&mut header[read..]).unwrap();
    }
    let head = parse_header(&header).unwrap();
    let mut frame = header.to_vec();
    frame.resize(8 + head.payload_len(), 0);
    stream.read_exact(&mut frame[8..]).unwrap();
    (frame, fds)
}

impl LiveRunner {
    fn attach(socket: &Path) -> Self {
        Self::attach_with_protocol_minor(socket, mev_api::control::PROTOCOL_MINOR)
    }

    fn attach_with_protocol_minor(socket: &Path, minor: u16) -> Self {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let mut stream = loop {
                if let Ok(stream) = UnixStream::connect(socket) {
                    break stream;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out connecting to {socket:?}"
                );
                thread::sleep(Duration::from_millis(25));
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut hello_msg = Hello::new(std::process::id());
            hello_msg.protocol_version = mev_version(PROTOCOL_MAJOR, minor);
            let mut hello = [0u8; Hello::FRAME_BYTES];
            hello_msg.encode_frame(&mut hello).unwrap();
            stream.write_all(&hello).unwrap();

            let (frame, mut fds) = read_first(&mut stream);
            match Frame::parse(&frame).unwrap() {
                Frame::Reject(_) => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for attach admission"
                    );
                    thread::sleep(Duration::from_millis(150));
                    continue;
                }
                Frame::Welcome(welcome) => {
                    welcome.validate().unwrap();
                    assert_eq!(fds.len(), 2);
                    let r_fd = fds.pop().unwrap();
                    let v_fd = fds.pop().unwrap();
                    let regions = RunnerRegions::attach(
                        v_fd,
                        r_fd,
                        &welcome.layout(),
                        &welcome.limits(),
                        welcome.generation,
                    )
                    .unwrap();
                    let control = regions.control().unwrap();
                    control.announce_ready();
                    let generation = welcome.generation;
                    while Instant::now() < deadline {
                        let status = mev::admin_status();
                        if status.attached && status.generation == generation {
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    let status = mev::admin_status();
                    assert!(status.attached && status.generation == generation);
                    let prod = regions.take_inject_producer().unwrap();
                    let status_ring = regions.take_ring(RING_STATUS).unwrap();
                    let res_ring = regions.take_ring(RING_INJECT_RESULTS).unwrap();
                    let events_ring = regions.take_ring(RING_EVENTS).unwrap();
                    let pools = (FIRST_POOL_RING..welcome.feed_ring_count)
                        .map(|id| regions.take_ring(id).unwrap())
                        .collect();
                    return Self {
                        stream,
                        generation,
                        welcome_capabilities: welcome.capabilities,
                        welcome_inject_enabled: welcome.inject_enabled(),
                        welcome_gate_enabled: welcome.gate_enabled(),
                        _regions: regions,
                        control,
                        prod,
                        status_ring,
                        res_ring,
                        events_ring,
                        pools,
                        beats: 0,
                        next_req_id: 1,
                    };
                }
                other => panic!("unexpected handshake frame: {other:?}"),
            }
        }
    }

    fn beat(&mut self) {
        self.beats = self.beats.wrapping_add(1);
        self.control.heartbeat.store_relaxed(self.beats);
    }

    fn subscribe_owner_programs(&mut self, programs: &[Pubkey]) {
        let owners: Vec<[u8; 32]> = programs.iter().map(Pubkey::to_bytes).collect();
        let mut frame = vec![0u8; subscribe_frame_len(owners.len(), 0).unwrap()];
        let header = SubscribeHeader {
            sub_version: 1,
            flags: SUB_FULL_WRITE_SET,
            max_account_bytes: u32::MAX,
            num_owner_programs: 0,
            num_accounts: 0,
        };
        encode_subscribe_frame(&mut frame, self.generation, &header, &owners, &[]).unwrap();
        self.stream.write_all(&frame).unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            self.beat();
            loop {
                match self.events_ring.poll().unwrap() {
                    FeedPoll::Record(view) if view.header().kind == KIND_SUBSCRIPTION_ACTIVE => {
                        self.events_ring.mirror_tail();
                        return;
                    }
                    FeedPoll::Record(_) | FeedPoll::Loss(_) => {}
                    FeedPoll::Empty | FeedPoll::Inactive | FeedPoll::Stale => break,
                }
            }
            self.events_ring.mirror_tail();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for SUBSCRIPTION_ACTIVE"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn wait_active_leader(&mut self, min_remaining_ticks: u64) -> BankStatus {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut latest = None;
        loop {
            self.beat();
            loop {
                match self.status_ring.poll().unwrap() {
                    FeedPoll::Record(view) if view.header().kind == KIND_BANK_STATUS => {
                        if let Ok(st) = BankStatus::parse(view.payload(), Framing::RingPayload) {
                            latest = Some(st);
                        }
                    }
                    FeedPoll::Record(_) | FeedPoll::Loss(_) => {}
                    FeedPoll::Empty | FeedPoll::Inactive | FeedPoll::Stale => break,
                }
            }
            self.status_ring.mirror_tail();
            if let Some(st) = latest
                && st.leader() == Some(WireLeaderState::LeaderBankActive)
                && st.tick_height + min_remaining_ticks < st.max_tick_height
            {
                return st;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for active leader BankStatus"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn next_req(&mut self, slot: u64, bank_id: u64) -> InjectRequest {
        let id = self.next_req_id;
        self.next_req_id += 1;
        InjectRequest {
            request_id: id,
            generation: self.generation,
            target_slot: slot,
            target_bank_id: bank_id,
            ..InjectRequest::ZERO
        }
    }

    fn send_inject(&mut self, req: &InjectRequest, txs: &[&[u8]]) -> InjectResult {
        self.publish_inject(req, txs);
        self.recv_result()
    }

    fn publish_inject(&mut self, req: &InjectRequest, txs: &[&[u8]]) {
        let mut buf = vec![0u8; 8192];
        let len = encode_inject_request(&mut buf, req, txs).unwrap();
        self.prod
            .publish(KIND_INJECT_REQUEST, 0, &buf[..len])
            .unwrap();
        self.wake_if_parked();
    }

    fn send_gate_decision(
        &mut self,
        slot: u64,
        trigger_signature: [u8; 64],
        kind: GateDecisionKind,
    ) {
        let rec = GateDecision::new(self.generation, slot, trigger_signature, kind);
        let mut buf = [0u8; GateDecision::SIZE];
        let n = rec.encode(&mut buf).unwrap();
        self.prod.publish(KIND_GATE_DECISION, 0, &buf[..n]).unwrap();
        self.wake_if_parked();
    }

    fn wake_if_parked(&self) {
        if self.control.inject_parked.load_seq_cst() != 0 {
            self.control.inject_wake.bump();
            let _ = self.control.inject_wake.wake(1);
        }
    }

    fn recv_result(&mut self) -> InjectResult {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            self.beat();
            match self.res_ring.poll().unwrap() {
                FeedPoll::Record(view) => {
                    assert_eq!(view.header().kind, KIND_INJECT_RESULT);
                    let res = InjectResult::parse(view.payload(), Framing::RingPayload).unwrap();
                    self.res_ring.mirror_tail();
                    return res;
                }
                FeedPoll::Loss(loss) => panic!("unexpected loss on ring 1: {loss:?}"),
                FeedPoll::Empty | FeedPoll::Inactive | FeedPoll::Stale => {}
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for INJECT_RESULT"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn drain_tx_commits(&mut self) -> Vec<TxCommitSample> {
        let mut out = Vec::new();
        for ring in &mut self.pools {
            loop {
                match ring.poll().unwrap() {
                    FeedPoll::Record(view) if view.header().kind == KIND_TX_COMMIT => {
                        if let Ok(FeedRecord::TxCommit(tx)) =
                            FeedRecord::parse_exact(KIND_TX_COMMIT, view.payload())
                        {
                            out.push(TxCommitSample {
                                slot: tx.fixed.prefix.slot,
                                bank_id: tx.fixed.prefix.bank_id,
                                commit_seq: tx.fixed.prefix.commit_seq,
                                tx_index: tx.fixed.tx_index,
                                err_code: tx.fixed.err_code,
                                origin: tx.fixed.tx_flags & TX_ORIGIN_MASK,
                                signature: tx.fixed.signature,
                            });
                        }
                    }
                    FeedPoll::Record(_) | FeedPoll::Loss(_) => {}
                    FeedPoll::Empty | FeedPoll::Inactive | FeedPoll::Stale => break,
                }
            }
            ring.mirror_tail();
        }
        out
    }
}

fn wire_tx(tx: &VersionedTransaction) -> Vec<u8> {
    bincode::serialize(tx).unwrap()
}

/// Builds a `ComputeBudgetInstruction::SetComputeUnitPrice(micro_lamports)`
/// instruction without requiring extra crate dependencies in `local-cluster`.
fn set_cu_price_ix(micro_lamports: u64) -> Instruction {
    let mut data = [0u8; 9];
    data[0] = 3; // ComputeBudgetInstruction::SetComputeUnitPrice discriminant
    data[1..9].copy_from_slice(&micro_lamports.to_le_bytes());
    Instruction::new_with_bytes(solana_sdk_ids::compute_budget::id(), &data, vec![])
}

fn trigger_transfer(
    payer: &Keypair,
    to: &Pubkey,
    lamports: u64,
    market_program: Pubkey,
    blockhash: solana_hash::Hash,
) -> Transaction {
    let mut ix = system_instruction::transfer(&payer.pubkey(), to, lamports);
    ix.accounts
        .push(AccountMeta::new_readonly(market_program, false));
    let msg = Message::new(&[ix], Some(&payer.pubkey()));
    Transaction::new(&[payer], msg, blockhash)
}

fn prioritized_trigger_transfer(
    payer: &Keypair,
    to: &Pubkey,
    lamports: u64,
    cu_price_micro_lamports: u64,
    market_program: Pubkey,
    blockhash: solana_hash::Hash,
) -> Transaction {
    let mut transfer_ix = system_instruction::transfer(&payer.pubkey(), to, lamports);
    transfer_ix
        .accounts
        .push(AccountMeta::new_readonly(market_program, false));
    let ixs = [set_cu_price_ix(cu_price_micro_lamports), transfer_ix];
    let msg = Message::new(&ixs, Some(&payer.pubkey()));
    Transaction::new(&[payer], msg, blockhash)
}

fn prioritized_transfer(
    payer: &Keypair,
    to: &Pubkey,
    lamports: u64,
    cu_price_micro_lamports: u64,
    blockhash: solana_hash::Hash,
) -> Transaction {
    let ixs = [
        set_cu_price_ix(cu_price_micro_lamports),
        system_instruction::transfer(&payer.pubkey(), to, lamports),
    ];
    let msg = Message::new(&ixs, Some(&payer.pubkey()));
    Transaction::new(&[payer], msg, blockhash)
}

fn start_cluster(socket: &Path, gate: MevGateConfig) -> LocalCluster {
    let mev_config = MevConfig {
        inject: true,
        max_injects_per_slot: 64,
        feed_rings: Some(FEED_RINGS),
        feed_ring_bytes: FEED_RING_BYTES,
        track_leader_tx_index: true,
        gate,
        ..MevConfig::new(socket.to_path_buf())
    };
    let config = ValidatorConfig {
        mev: Some(mev_config),
        ..ValidatorConfig::default_for_test()
    };
    let mut cluster_config = ClusterConfig {
        node_stakes: vec![NODE_STAKE],
        validator_configs: make_identical_validator_configs(&config, 1),
        ..ClusterConfig::default()
    };
    LocalCluster::new(&mut cluster_config, SocketAddrSpace::Unspecified)
}

/// 1. Intrabatch split + market gate + inline drain at `idx + 1`:
///    Submit trigger tx + contending competitor tx targeting the same writable
///    account; verify competitor is deferred and the module's triggered
///    injection lands inline immediately at `idx + 1` strictly before the
///    competitor tx with `ORIGIN_MEV_INJECT`.
#[test]
#[serial]
fn local_cluster_intrabatch_split_and_inline_drain_idx_plus_one() {
    let dir = SocketDir::new("split-inline");
    let cluster = start_cluster(
        &dir.socket(),
        MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 3_000,
            batch_split: true,
            slot_budget_us: 50_000,
            min_slot_remaining_ms: 20,
            dry_run: false,
        },
    );
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();

    // Fund three distinct payers + initialize shared writable account.
    let trigger_payer = Keypair::new();
    let competitor_payer = Keypair::new();
    let arb_payer = Keypair::new();
    let shared_pool = Keypair::new().pubkey();
    let bh = rpc.get_latest_blockhash().unwrap();
    for dest in [
        trigger_payer.pubkey(),
        competitor_payer.pubkey(),
        arb_payer.pubkey(),
        shared_pool,
    ] {
        let fund = transfer(&cluster.funding_keypair, &dest, rent + 50_000_000, bh);
        rpc.send_and_confirm_transaction(&fund).unwrap();
    }

    let market_program = Pubkey::new_unique();
    let mut runner = LiveRunner::attach(&dir.socket());
    assert!(runner.welcome_inject_enabled);
    assert!(runner.welcome_gate_enabled);
    runner.subscribe_owner_programs(&[solana_sdk_ids::system_program::id(), market_program]);
    // Wait for a fresh leader slot with plenty of headroom and drain stale commits.
    let _ = runner.wait_active_leader(20);
    let _ = runner.drain_tx_commits();

    let bh = rpc.get_latest_blockhash().unwrap();
    let trigger_tx = prioritized_trigger_transfer(
        &trigger_payer,
        &shared_pool,
        1_000,
        100_000,
        market_program,
        bh,
    );
    let competitor_tx = prioritized_transfer(&competitor_payer, &shared_pool, 2_000, 1_000, bh);
    let arb_tx = VersionedTransaction::from(transfer(&arb_payer, &shared_pool, 3_000, bh));

    let trigger_sig_bytes: [u8; 64] = trigger_tx.signatures[0].into();
    let competitor_sig_bytes: [u8; 64] = competitor_tx.signatures[0].into();
    let arb_sig_bytes: [u8; 64] = arb_tx.signatures[0].into();
    let arb_wire = wire_tx(&arb_tx);

    // Pre-warm a second RPC client so `competitor_tx` hits TPU/BankingStage
    // immediately once `trigger_tx` activates the market gate.
    let rpc_a = cluster.build_rpc_client(&identity).unwrap();
    let rpc_b = cluster.build_rpc_client(&identity).unwrap();
    let _ = rpc_b.get_slot().unwrap();
    let send_cfg = RpcSendTransactionConfig {
        skip_preflight: true,
        ..RpcSendTransactionConfig::default()
    };
    let (comp_go_tx, comp_go_rx) = mpsc::channel::<()>();
    let comp_send = competitor_tx.clone();
    let comp_sender = thread::spawn(move || {
        if comp_go_rx.recv().is_ok() {
            let _ = rpc_b
                .send_transaction_with_config(&comp_send, send_cfg)
                .unwrap();
        }
    });

    // Responder thread watches TX_COMMIT for `trigger_tx`, extends the gate
    // via `GateDecision::PendingBuild`, releases `competitor_tx` straight into
    // the active market gate, waits past `decision_wait_us` (3 ms) while
    // staying well inside `wait_us` (10 ms), then injects `arb_tx` with
    // `REQ_REQUIRE_TRIGGER`.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let responder = thread::spawn(move || {
        let mut trigger_commit: Option<TxCommitSample> = None;
        let mut arb_commit: Option<TxCommitSample> = None;
        let mut competitor_commit: Option<TxCommitSample> = None;
        let mut observed_same_slot: Vec<(u64, u64, u32, [u8; 64])> = Vec::new();
        let mut inject_res: Option<InjectResult> = None;
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline && !stop_bg.load(Ordering::Relaxed) {
            runner.beat();
            for rec in runner.drain_tx_commits() {
                observed_same_slot.push((rec.slot, rec.bank_id, rec.tx_index, rec.signature));
                if rec.signature == trigger_sig_bytes && trigger_commit.is_none() {
                    let trig_slot = rec.slot;
                    let trig_bank_id = rec.bank_id;
                    trigger_commit = Some(rec);
                    runner.send_gate_decision(
                        trig_slot,
                        trigger_sig_bytes,
                        GateDecisionKind::PendingBuild,
                    );
                    let _ = comp_go_tx.send(());
                    // Wait 3.5 ms (> 3 ms decision_wait_us, < 10 ms wait_us)
                    // so PendingBuild extension is exercised and competitor_tx
                    // arrives while the market gate holds `shared_pool`.
                    thread::sleep(Duration::from_micros(3_500));
                    let mut req = runner.next_req(trig_slot, trig_bank_id);
                    req.req_flags = REQ_REQUIRE_TRIGGER;
                    req.trigger_signature = trigger_sig_bytes;
                    let res = runner.send_inject(&req, &[&arb_wire]);
                    inject_res = Some(res);
                } else if rec.signature == arb_sig_bytes {
                    arb_commit = Some(rec);
                } else if rec.signature == competitor_sig_bytes {
                    competitor_commit = Some(rec);
                }
            }
            if trigger_commit.is_some()
                && arb_commit.is_some()
                && competitor_commit.is_some()
                && inject_res.is_some()
            {
                break;
            }
            thread::sleep(Duration::from_micros(100));
        }
        (
            trigger_commit,
            arb_commit,
            competitor_commit,
            observed_same_slot,
            inject_res,
        )
    });

    rpc_a
        .send_transaction_with_config(&trigger_tx, send_cfg)
        .unwrap();
    comp_sender.join().unwrap();

    let (trigger_commit, arb_commit, competitor_commit, observed_commits, inject_res) =
        responder.join().unwrap();
    stop.store(true, Ordering::Relaxed);

    let trig = trigger_commit.expect("observed TX_COMMIT for trigger_tx");
    let arb = arb_commit.expect("observed TX_COMMIT for inline arb_tx");
    let comp = competitor_commit.expect("observed TX_COMMIT for competitor_tx");
    let res = inject_res.expect("received INJECT_RESULT for arb_tx");

    assert_eq!(res.status(), Some(RequestStatus::Executed));
    assert_eq!(res.tx(0), Some(TxStatus::CommittedOk));
    assert_eq!(trig.err_code, 0, "trigger_tx must succeed");
    assert_eq!(arb.err_code, 0, "arb_tx must succeed");
    assert_eq!(comp.err_code, 0, "competitor_tx must succeed");
    assert_eq!(arb.origin, ORIGIN_MEV_INJECT);
    assert_eq!((arb.slot, arb.bank_id), (trig.slot, trig.bank_id));
    assert_ne!(trig.tx_index, u32::MAX, "track_leader_tx_index enabled");
    assert_ne!(arb.tx_index, u32::MAX);
    // Arb landed immediately after trigger (at idx + 1 in non-vote order) and
    // strictly BEFORE the deferred competitor!
    assert!(
        arb.tx_index > trig.tx_index && arb.commit_seq > trig.commit_seq,
        "arb must follow trigger: trig=({}, {}), arb=({}, {})",
        trig.tx_index,
        trig.commit_seq,
        arb.tx_index,
        arb.commit_seq
    );
    let intervening_non_vote = observed_commits
        .iter()
        .filter(|&&(slot, bank_id, idx, _)| {
            slot == trig.slot
                && bank_id == trig.bank_id
                && idx > trig.tx_index
                && idx < arb.tx_index
        })
        .count();
    assert_eq!(
        intervening_non_vote, 0,
        "no non-vote tx may land between trigger (idx={}) and inline arb (idx={})",
        trig.tx_index, arb.tx_index
    );
    assert!(
        comp.slot > arb.slot || (comp.slot == arb.slot && comp.tx_index > arb.tx_index),
        "competitor must land strictly after inline arb: arb=(slot {}, idx {}), comp=(slot {}, \
         idx {})",
        arb.slot,
        arb.tx_index,
        comp.slot,
        comp.tx_index
    );

    let metrics = mev::global_gate().metrics_snapshot();
    assert!(
        metrics.pending_build >= 1 && metrics.inline_injected >= 1 && metrics.inline_executed >= 1,
        "expected PendingBuild + inline execution metrics: {metrics:?}"
    );
    let expected_balance = rent + 50_000_000 + 1_000 + 2_000 + 3_000;
    let balance_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < balance_deadline {
        if rpc
            .get_balance_with_commitment(&shared_pool, CommitmentConfig::processed())
            .unwrap()
            .value
            >= expected_balance
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        rpc.get_balance_with_commitment(&shared_pool, CommitmentConfig::processed())
            .unwrap()
            .value,
        expected_balance
    );
}

/// 2. `GateDecision::DoneNoArb` fast-release wakes waiting worker well before
///    the 10 ms `wait_us` hard timeout with zero timeouts recorded.
#[test]
#[serial]
fn local_cluster_gate_decision_done_no_arb_fast_release() {
    let dir = SocketDir::new("done-no-arb");
    let cluster = start_cluster(
        &dir.socket(),
        MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 3_000,
            batch_split: true,
            slot_budget_us: 50_000,
            min_slot_remaining_ms: 20,
            dry_run: false,
        },
    );
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();

    let payer = Keypair::new();
    let dest = Keypair::new().pubkey();
    let bh = rpc.get_latest_blockhash().unwrap();
    rpc.send_and_confirm_transaction(&transfer(
        &cluster.funding_keypair,
        &payer.pubkey(),
        rent + 50_000_000,
        bh,
    ))
    .unwrap();
    rpc.send_and_confirm_transaction(&transfer(&cluster.funding_keypair, &dest, rent, bh))
        .unwrap();

    let market_program = Pubkey::new_unique();
    let mut runner = LiveRunner::attach(&dir.socket());
    assert!(runner.welcome_gate_enabled);
    runner.subscribe_owner_programs(&[solana_sdk_ids::system_program::id(), market_program]);
    let _ = runner.wait_active_leader(15);
    let _ = runner.drain_tx_commits();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let responder = thread::spawn(move || {
        let mut sent = 0u64;
        while !stop_bg.load(Ordering::Relaxed) {
            runner.beat();
            for rec in runner.drain_tx_commits() {
                runner.send_gate_decision(rec.slot, rec.signature, GateDecisionKind::DoneNoArb);
                sent += 1;
            }
            thread::sleep(Duration::from_micros(50));
        }
        sent
    });

    let bh = rpc.get_latest_blockhash().unwrap();
    for amount in [101u64, 102, 103] {
        let tx = trigger_transfer(&payer, &dest, amount, market_program, bh);
        rpc.send_and_confirm_transaction(&tx).unwrap();
    }

    stop.store(true, Ordering::Relaxed);
    let sent = responder.join().unwrap();
    assert!(sent >= 3, "responder should send DoneNoArb for >=3 commits");

    let m = mev::global_gate().metrics_snapshot();
    assert!(
        m.done_no_arb >= 1,
        "expected DoneNoArb fast-releases in MevGate: {m:?}"
    );
    assert_eq!(m.timeouts_hard, 0, "expected 0 hard timeouts: {m:?}");
    assert_eq!(
        m.timeouts_decision, 0,
        "expected 0 decision timeouts: {m:?}"
    );
}

/// 3. Module crash/disconnect mid-wait wakes worker immediately with zero
///    leaked gates and uninterrupted block production.
#[test]
#[serial]
fn local_cluster_module_disconnect_mid_wait_wakes_immediately_with_zero_leaks() {
    let dir = SocketDir::new("disconnect");
    let cluster = start_cluster(
        &dir.socket(),
        MevGateConfig {
            wait_us: 10_000,
            decision_wait_us: 3_000,
            batch_split: true,
            slot_budget_us: 50_000,
            min_slot_remaining_ms: 20,
            dry_run: false,
        },
    );
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();

    let payer = Keypair::new();
    let dest = Keypair::new().pubkey();
    let bh = rpc.get_latest_blockhash().unwrap();
    rpc.send_and_confirm_transaction(&transfer(
        &cluster.funding_keypair,
        &payer.pubkey(),
        rent + 50_000_000,
        bh,
    ))
    .unwrap();
    rpc.send_and_confirm_transaction(&transfer(&cluster.funding_keypair, &dest, rent, bh))
        .unwrap();

    let market_program = Pubkey::new_unique();
    let mut runner = LiveRunner::attach(&dir.socket());
    runner.subscribe_owner_programs(&[solana_sdk_ids::system_program::id(), market_program]);
    let _ = runner.wait_active_leader(15);
    let _ = runner.drain_tx_commits();

    let bh = rpc.get_latest_blockhash().unwrap();
    let trig = trigger_transfer(&payer, &dest, 555, market_program, bh);
    let trig_sig: [u8; 64] = trig.signatures[0].into();

    // Watch for TX_COMMIT(trig) (while banking worker is waiting in the 10ms
    // gate) and immediately drop the runner socket (abrupt crash).
    let crash_thread = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            runner.beat();
            for rec in runner.drain_tx_commits() {
                if rec.signature == trig_sig {
                    drop(runner);
                    return true;
                }
            }
            thread::sleep(Duration::from_micros(50));
        }
        false
    });

    rpc.send_and_confirm_transaction(&trig).unwrap();
    assert!(
        crash_thread.join().unwrap(),
        "runner observed trigger commit and crashed mid-wait"
    );

    let detach_deadline = Instant::now() + Duration::from_secs(10);
    while mev::admin_status().attached {
        assert!(Instant::now() < detach_deadline, "validator did not detach");
        thread::sleep(Duration::from_millis(10));
    }

    let st = mev::global_gate().status(true, false);
    assert_eq!(st.active_triggers, 0, "zero leaked triggers after crash");
    assert_eq!(st.active_accounts, 0, "zero leaked accounts after crash");

    // Verify block production advances smoothly after disconnect.
    let slot_before = rpc.get_slot().unwrap();
    let slot_deadline = Instant::now() + Duration::from_secs(15);
    while rpc.get_slot().unwrap() < slot_before + 3 {
        assert!(Instant::now() < slot_deadline, "slots stalled after crash");
        thread::sleep(Duration::from_millis(50));
    }
}

/// 4. Slot budget cap and end-of-slot guard force immediate bypass under flood.
#[test]
#[serial]
fn local_cluster_slot_budget_and_end_of_slot_guard_bypass_under_flood() {
    let dir = SocketDir::new("budget-eos");
    let cluster = start_cluster(
        &dir.socket(),
        MevGateConfig {
            wait_us: 5_000,
            decision_wait_us: 5_000,
            batch_split: true,
            slot_budget_us: 6_000,
            min_slot_remaining_ms: 50,
            dry_run: false,
        },
    );
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();

    let mut payers = Vec::new();
    let mut dests = Vec::new();
    let bh = rpc.get_latest_blockhash().unwrap();
    for _ in 0..8 {
        let p = Keypair::new();
        let d = Keypair::new().pubkey();
        rpc.send_and_confirm_transaction(&transfer(
            &cluster.funding_keypair,
            &p.pubkey(),
            rent + 10_000_000,
            bh,
        ))
        .unwrap();
        rpc.send_and_confirm_transaction(&transfer(&cluster.funding_keypair, &d, rent, bh))
            .unwrap();
        payers.push(p);
        dests.push(d);
    }

    let market_program = Pubkey::new_unique();
    let mut runner = LiveRunner::attach(&dir.socket());
    runner.subscribe_owner_programs(&[solana_sdk_ids::system_program::id(), market_program]);

    // Heartbeat thread: runner intentionally sends NO GateDecision / InjectTx
    // so every gated trigger waits until timeout or budget bypass.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let hb = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            runner.beat();
            let _ = runner.drain_tx_commits();
            thread::sleep(Duration::from_millis(2));
        }
        runner
    });

    // Part A: flood 8 triggers inside a slot with 6 ms slot budget and 5 ms wait_us.
    let send_cfg = RpcSendTransactionConfig {
        skip_preflight: true,
        ..RpcSendTransactionConfig::default()
    };
    let bh = rpc.get_latest_blockhash().unwrap();
    for round in 0..3u64 {
        for (p, d) in payers.iter().zip(dests.iter()) {
            let tx = trigger_transfer(p, d, 100 + round, market_program, bh);
            let _ = rpc.send_transaction_with_config(&tx, send_cfg);
        }
        thread::sleep(Duration::from_millis(40));
    }
    let m_budget = mev::global_gate().metrics_snapshot();
    assert!(
        m_budget.budget_bypasses >= 1,
        "expected slot budget bypasses under flood: {m_budget:?}"
    );

    // Part B: raise min_slot_remaining_ms to 300 ms and budget to 50 ms, then
    // send triggers across slot boundaries to trigger end_of_slot_bypasses.
    mev::global_gate().set_config(MevGateConfig {
        wait_us: 5_000,
        decision_wait_us: 5_000,
        batch_split: true,
        slot_budget_us: 50_000,
        min_slot_remaining_ms: 300,
        dry_run: false,
    });
    let bh = rpc.get_latest_blockhash().unwrap();
    for round in 10..14u64 {
        for (p, d) in payers.iter().zip(dests.iter()) {
            let tx = trigger_transfer(p, d, 200 + round, market_program, bh);
            let _ = rpc.send_transaction_with_config(&tx, send_cfg);
        }
        thread::sleep(Duration::from_millis(80));
    }
    let m_eos = mev::global_gate().metrics_snapshot();
    assert!(
        m_eos.end_of_slot_bypasses >= 1,
        "expected end-of-slot bypasses: {m_eos:?}"
    );

    stop.store(true, Ordering::Relaxed);
    let _runner = hb.join().unwrap();
}

/// 5. Vote immunity, `dry-run` telemetry without deferring, and runtime
///    `setMevGate` toggling `off -> dry-run -> armed -> off` without restart.
#[test]
#[serial]
fn local_cluster_vote_immunity_dry_run_and_runtime_toggle() {
    let dir = SocketDir::new("toggle");
    // Start with MevGate completely OFF (defaults).
    let cluster = start_cluster(&dir.socket(), MevGateConfig::default());
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();

    let payer = Keypair::new();
    let dest = Keypair::new().pubkey();
    let bh = rpc.get_latest_blockhash().unwrap();
    rpc.send_and_confirm_transaction(&transfer(
        &cluster.funding_keypair,
        &payer.pubkey(),
        rent + 50_000_000,
        bh,
    ))
    .unwrap();
    rpc.send_and_confirm_transaction(&transfer(&cluster.funding_keypair, &dest, rent, bh))
        .unwrap();

    let market_program = Pubkey::new_unique();
    let mut runner = LiveRunner::attach(&dir.socket());
    assert!(
        runner.welcome_gate_enabled,
        "WELCOME_CAP_GATE negotiated even when wait_us=0"
    );
    runner.subscribe_owner_programs(&[solana_sdk_ids::system_program::id(), market_program]);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let hb = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            runner.beat();
            let _ = runner.drain_tx_commits();
            thread::sleep(Duration::from_millis(2));
        }
        runner
    });

    // Phase 1: OFF — zero gate activity.
    let st_off = mev::global_gate().status(true, false);
    assert_eq!(st_off.wait_us, 0);
    assert!(!st_off.batch_split);
    assert!(!st_off.dry_run);
    let bh = rpc.get_latest_blockhash().unwrap();
    rpc.send_and_confirm_transaction(&trigger_transfer(&payer, &dest, 10, market_program, bh))
        .unwrap();
    assert_eq!(mev::global_gate().metrics_snapshot().triggers_seen, 0);

    // Phase 2: runtime toggle to DRY-RUN without restart.
    mev::global_gate().apply_update(&MevGateUpdate {
        wait_us: Some(5_000),
        decision_wait_us: Some(5_000),
        batch_split: Some(true),
        dry_run: Some(true),
        ..Default::default()
    });
    let st_dry = mev::global_gate().status(true, false);
    assert!(st_dry.dry_run && st_dry.wait_us == 5_000 && st_dry.batch_split);
    let bh = rpc.get_latest_blockhash().unwrap();
    rpc.send_and_confirm_transaction(&trigger_transfer(&payer, &dest, 20, market_program, bh))
        .unwrap();
    let m_dry = mev::global_gate().metrics_snapshot();
    assert!(
        m_dry.triggers_seen >= 1,
        "dry-run must count triggers: {m_dry:?}"
    );
    assert_eq!(m_dry.timeouts_hard, 0, "dry-run must never wait: {m_dry:?}");
    assert_eq!(mev::global_gate().status(true, false).active_triggers, 0);

    // Phase 3: runtime toggle to ARMED (dry_run = false) — utility-only
    // transactions do not trigger, while market-program triggers wait cleanly
    // and votes continue advancing slots uninterrupted.
    mev::global_gate().apply_update(&MevGateUpdate {
        dry_run: Some(false),
        ..Default::default()
    });
    let triggers_before_plain = mev::global_gate().metrics_snapshot().triggers_seen;
    let bh = rpc.get_latest_blockhash().unwrap();
    rpc.send_and_confirm_transaction(&transfer(&payer, &dest, 25, bh))
        .unwrap();
    let m_after_plain = mev::global_gate().metrics_snapshot();
    assert_eq!(
        m_after_plain.triggers_seen, triggers_before_plain,
        "plain system-program transfer must not trigger MevGate even when subscribed"
    );
    assert_eq!(
        m_after_plain.timeouts_hard, 0,
        "plain system-program transfer must incur zero gate wait"
    );

    let slot_before = rpc.get_slot().unwrap();
    let bh = rpc.get_latest_blockhash().unwrap();
    rpc.send_and_confirm_transaction(&trigger_transfer(&payer, &dest, 30, market_program, bh))
        .unwrap();
    let m_armed = mev::global_gate().metrics_snapshot();
    assert!(
        m_armed.timeouts_hard >= 1 || m_armed.end_of_slot_bypasses >= 1,
        "armed gate must actively engage: {m_armed:?}"
    );
    let slot_deadline = Instant::now() + Duration::from_secs(10);
    while rpc.get_slot().unwrap() < slot_before + 2 {
        assert!(
            Instant::now() < slot_deadline,
            "votes/slots stalled while armed"
        );
        thread::sleep(Duration::from_millis(50));
    }

    // Phase 4: runtime toggle back to OFF (`wait_us = 0, batch_split = false`).
    mev::global_gate().apply_update(&MevGateUpdate {
        wait_us: Some(0),
        batch_split: Some(false),
        ..Default::default()
    });
    let st_final = mev::global_gate().status(true, false);
    assert_eq!(st_final.wait_us, 0);
    assert!(!st_final.batch_split);
    assert_eq!(st_final.active_triggers, 0);
    assert_eq!(st_final.active_accounts, 0);

    let triggers_before_off = mev::global_gate().metrics_snapshot().triggers_seen;
    let bh = rpc.get_latest_blockhash().unwrap();
    rpc.send_and_confirm_transaction(&trigger_transfer(&payer, &dest, 40, market_program, bh))
        .unwrap();
    assert_eq!(
        mev::global_gate().metrics_snapshot().triggers_seen,
        triggers_before_off,
        "disarmed gate must add zero trigger processing"
    );

    stop.store(true, Ordering::Relaxed);
    let _runner = hb.join().unwrap();
}

/// 6. ABI `1.1` / protocol `1.5` backward compatibility: a protocol `1.5`
///    runner attaches to the WP7 (`1.6`) validator, receives ONLY
///    `WELCOME_CAP_INJECT` (without `WELCOME_CAP_GATE`), and injects cleanly.
#[test]
#[serial]
fn local_cluster_protocol_1_5_abi_1_1_backward_compatibility() {
    let dir = SocketDir::new("compat-1-5");
    let cluster = start_cluster(&dir.socket(), MevGateConfig::default());
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();

    let payer = Keypair::new();
    let recipient = Keypair::new().pubkey();
    let bh = rpc.get_latest_blockhash().unwrap();
    rpc.send_and_confirm_transaction(&transfer(
        &cluster.funding_keypair,
        &payer.pubkey(),
        rent + 50_000_000,
        bh,
    ))
    .unwrap();

    let mut runner = LiveRunner::attach_with_protocol_minor(&dir.socket(), 5);
    assert_eq!(mev::admin_status().protocol_version.as_deref(), Some("1.5"));
    assert_eq!(runner.welcome_capabilities, WELCOME_CAP_INJECT);
    assert!(runner.welcome_inject_enabled);
    assert!(!runner.welcome_gate_enabled);

    let gate_status = mev::global_gate().status(true, false);
    assert!(gate_status.module_attached);
    assert!(!gate_status.module_gate_capable);

    let bh = rpc.get_latest_blockhash().unwrap();
    let vtx = VersionedTransaction::from(transfer(&payer, &recipient, rent + 1_234, bh));
    let wire = wire_tx(&vtx);
    let mut executed = false;
    for _ in 0..10 {
        let st = runner.wait_active_leader(20);
        let req = runner.next_req(st.prefix.slot, st.prefix.bank_id);
        let res = runner.send_inject(&req, &[&wire]);
        if res.status() == Some(RequestStatus::Executed) {
            assert_eq!(res.tx(0), Some(TxStatus::CommittedOk));
            executed = true;
            break;
        }
        assert!(
            matches!(
                res.status(),
                Some(
                    RequestStatus::StaleBank
                        | RequestStatus::NotLeader
                        | RequestStatus::RecordFailed
                )
            ),
            "unexpected status: {res:?}"
        );
    }
    assert!(executed, "protocol 1.5 peer must still inject cleanly");
}
