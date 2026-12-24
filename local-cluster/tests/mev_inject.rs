//! End-to-end `LocalCluster` tests for the WP4 validator `mevInject` path
//! (design sections 5.4, 6, 28.5, 30).
#![cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use {
    mev_api::{
        access::{Load32, Store64},
        control::{Frame, Hello, encode_subscribe_frame, parse_header, subscribe_frame_len},
        epoch::FeedPoll,
        layout::{
            FIRST_POOL_RING, KIND_INJECT_REQUEST, RING_EVENTS, RING_INJECT_RESULTS, RING_STATUS,
        },
        park::WakeWord,
        shm::{InboundProducer, RunnerControl, RunnerRegions, RunnerRing},
        wire::{
            BankStatus, FeedRecord, Framing, InjectRequest, InjectResult, KIND_BANK_STATUS,
            KIND_INJECT_RESULT, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT,
            LeaderState as WireLeaderState, REQ_ALL_OR_NOTHING, REQ_REQUIRE_TRIGGER, RequestStatus,
            SUB_FULL_WRITE_SET, SubscribeHeader, TX_ORIGIN_MASK, TxStatus, encode_inject_request,
        },
    },
    nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg},
    serial_test::serial,
    solana_commitment_config::CommitmentConfig,
    solana_core::{
        mev::{self, MevConfig, ORIGIN_MEV_INJECT},
        validator::ValidatorConfig,
    },
    solana_instruction::Instruction,
    solana_keypair::Keypair,
    solana_local_cluster::{
        cluster::Cluster,
        local_cluster::{ClusterConfig, LocalCluster},
        validator_configs::make_identical_validator_configs,
    },
    solana_message::{AddressLookupTableAccount, VersionedMessage, v0},
    solana_net_utils::SocketAddrSpace,
    solana_program_binaries::jito_tip_payment,
    solana_pubkey::Pubkey,
    solana_signature::Signature,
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
        let dir = std::env::temp_dir().join(format!("mev-inj-{tag}-{}", std::process::id()));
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

struct LiveRunner {
    stream: UnixStream,
    generation: u64,
    welcome_inject_enabled: bool,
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
            let mut hello = [0u8; Hello::FRAME_BYTES];
            Hello::new(std::process::id())
                .encode_frame(&mut hello)
                .unwrap();
            stream.write_all(&hello).unwrap();

            let (frame, mut fds) = read_first(&mut stream);
            match Frame::parse(&frame).unwrap() {
                Frame::Reject(_) => {
                    // Attach rate limit after recent disconnect: retry after brief wait.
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
                        welcome_inject_enabled: welcome.inject_enabled(),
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

    fn subscribe_accounts(&mut self, accounts: &[Pubkey]) {
        let keys: Vec<[u8; 32]> = accounts.iter().map(Pubkey::to_bytes).collect();
        let mut frame = vec![0u8; subscribe_frame_len(0, keys.len()).unwrap()];
        let header = SubscribeHeader {
            sub_version: 1,
            flags: SUB_FULL_WRITE_SET,
            max_account_bytes: u32::MAX,
            num_owner_programs: 0,
            num_accounts: 0,
        };
        encode_subscribe_frame(&mut frame, self.generation, &header, &[], &keys).unwrap();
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

    /// Waits for an active leader `BankStatus` with headroom before slot end.
    fn wait_active_leader(&mut self) -> BankStatus {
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
                && st.tick_height + 4 < st.max_tick_height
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
        let mut buf = vec![0u8; 8192];
        let len = encode_inject_request(&mut buf, req, txs).unwrap();
        self.prod
            .publish(KIND_INJECT_REQUEST, 0, &buf[..len])
            .unwrap();
        self.wake_if_parked();
        self.recv_result()
    }

    fn send_raw(&mut self, payload: &[u8]) -> InjectResult {
        self.prod.publish(KIND_INJECT_REQUEST, 0, payload).unwrap();
        self.wake_if_parked();
        self.recv_result()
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

    fn drain_tx_commits(&mut self) -> Vec<(u64, u64, u64, u8, [u8; 64])> {
        let mut out = Vec::new();
        for ring in &mut self.pools {
            loop {
                match ring.poll().unwrap() {
                    FeedPoll::Record(view) if view.header().kind == KIND_TX_COMMIT => {
                        if let Ok(FeedRecord::TxCommit(tx)) =
                            FeedRecord::parse_exact(KIND_TX_COMMIT, view.payload())
                        {
                            out.push((
                                tx.fixed.prefix.slot,
                                tx.fixed.prefix.bank_id,
                                tx.fixed.prefix.commit_seq,
                                tx.fixed.tx_flags & TX_ORIGIN_MASK,
                                tx.fixed.signature,
                            ));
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

fn start_cluster(socket: &Path, inject: bool, max_injects_per_slot: u32) -> LocalCluster {
    let mev_config = MevConfig {
        inject,
        max_injects_per_slot,
        feed_rings: Some(FEED_RINGS),
        feed_ring_bytes: FEED_RING_BYTES,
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

/// Live LocalCluster test:
/// - Executes injected transaction on the active leader bank and verifies on-chain commit
///   + `ORIGIN_MEV_INJECT` (3) on `TX_COMMIT`.
/// - Verifies `REQUIRE_TRIGGER` ordering: rejects uncommitted trigger (`17 TRIGGER_NOT_COMMITTED`),
///   then commits a trigger tx and injects with `REQUIRE_TRIGGER` on the same bank, confirming
///   strict ordering (`injected commit_seq > trigger commit_seq` in the same bank).
/// - Exercises reject codes `1, 2, 3, 4, 8, 9, 10, 11, 12, 13, 17` against the live validator.
/// - Abruptly kills the runner mid-slot and verifies block production continues unaffected.
#[test]
#[serial]
fn local_cluster_mev_inject_end_to_end_and_runner_kill() {
    let dir = SocketDir::new("e2e");
    let cluster = start_cluster(&dir.socket(), true, 64);
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();

    // Fund a dedicated payer so balance checks are completely isolated.
    let payer = Keypair::new();
    let recipient = Keypair::new().pubkey();
    let bh = rpc.get_latest_blockhash().unwrap();
    let fund_tx = transfer(
        &cluster.funding_keypair,
        &payer.pubkey(),
        rent + 100_000_000,
        bh,
    );
    rpc.send_and_confirm_transaction(&fund_tx).unwrap();

    let mut runner = LiveRunner::attach(&dir.socket());
    assert!(runner.welcome_inject_enabled);
    runner.subscribe_accounts(&[recipient]);

    // 1. BAD_ENCODING (wire framing & bad tx bincode).
    let st = runner.wait_active_leader();
    assert_eq!(
        runner.send_raw(&[0u8; 32]).status(),
        Some(RequestStatus::BadEncoding)
    );
    let req = runner.next_req(st.prefix.slot, st.prefix.bank_id);
    assert_eq!(
        runner.send_inject(&req, &[&[0xFF, 0xFE]]).status(),
        Some(RequestStatus::BadEncoding)
    );

    // 2. STALE_GENERATION.
    let bh = rpc.get_latest_blockhash().unwrap();
    let good_vtx = VersionedTransaction::from(transfer(&payer, &recipient, rent + 1_000, bh));
    let good_bytes = wire_tx(&good_vtx);
    let mut req = runner.next_req(st.prefix.slot, st.prefix.bank_id);
    req.generation = runner.generation + 5;
    assert_eq!(
        runner.send_inject(&req, &[&good_bytes]).status(),
        Some(RequestStatus::StaleGeneration)
    );

    // 3. UNSUPPORTED (ALL_OR_NOTHING bit 0).
    let mut req = runner.next_req(st.prefix.slot, st.prefix.bank_id);
    req.req_flags = REQ_ALL_OR_NOTHING;
    assert_eq!(
        runner.send_inject(&req, &[&good_bytes]).status(),
        Some(RequestStatus::Unsupported)
    );

    // 8. STALE_BANK (wrong slot).
    let st = runner.wait_active_leader();
    let stale_req = runner.next_req(st.prefix.slot + 50, st.prefix.bank_id);
    assert_eq!(
        runner.send_inject(&stale_req, &[&good_bytes]).status(),
        Some(RequestStatus::StaleBank)
    );

    // 4. DUPLICATE_REQUEST (reusing `stale_req.request_id`).
    assert_eq!(
        runner.send_inject(&stale_req, &[&good_bytes]).status(),
        Some(RequestStatus::DuplicateRequest)
    );

    // Execute a valid single-tx inject on an active leader bank (retry if slot rotated right at boundary).
    let mut executed_bank = None;
    for _ in 0..10 {
        let st = runner.wait_active_leader();
        let req = runner.next_req(st.prefix.slot, st.prefix.bank_id);
        let res = runner.send_inject(&req, &[&good_bytes]);
        if res.status() == Some(RequestStatus::Executed) {
            assert_eq!(res.tx(0), Some(TxStatus::CommittedOk));
            executed_bank = Some((res.prefix.slot, res.prefix.bank_id));
            break;
        }
        assert!(
            matches!(
                res.status(),
                Some(RequestStatus::StaleBank | RequestStatus::NotLeader)
            ),
            "unexpected status: {res:?}"
        );
    }
    let (exec_slot, exec_bank_id) = executed_bank.expect("inject executed on active leader bank");

    // Verify TX_COMMIT carries ORIGIN_MEV_INJECT (3) and on-chain balance increased.
    let good_sig: [u8; 64] = good_vtx.signatures[0].into();
    let mut trigger_commit_seq = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        runner.beat();
        for (slot, bank_id, commit_seq, origin, sig) in runner.drain_tx_commits() {
            if sig == good_sig {
                assert_eq!((slot, bank_id), (exec_slot, exec_bank_id));
                assert_eq!(origin, ORIGIN_MEV_INJECT);
                trigger_commit_seq = Some(commit_seq);
            }
        }
        if trigger_commit_seq.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let trigger_commit_seq = trigger_commit_seq.expect("observed TX_COMMIT for injected tx");

    // Verify codes 9, 10, 11, 12, 13, 17 against an active leader bank.
    let retry_active = |runner: &mut LiveRunner,
                        build_req: &dyn Fn(&mut LiveRunner, &BankStatus) -> InjectRequest,
                        txs: &[&[u8]],
                        expected: RequestStatus| {
        for _ in 0..10 {
            let st = runner.wait_active_leader();
            let req = build_req(runner, &st);
            let res = runner.send_inject(&req, txs);
            if res.status() == Some(expected) {
                return;
            }
            assert!(
                matches!(
                    res.status(),
                    Some(RequestStatus::StaleBank | RequestStatus::NotLeader)
                ),
                "expected {expected:?}, got {res:?}"
            );
        }
        panic!("did not observe {expected:?} within 10 leader bank attempts");
    };

    // 9. DUPLICATE_TX.
    let dup_tx = wire_tx(&VersionedTransaction::from(transfer(
        &payer, &recipient, 111, bh,
    )));
    retry_active(
        &mut runner,
        &|r, st| r.next_req(st.prefix.slot, st.prefix.bank_id),
        &[&dup_tx, &dup_tx],
        RequestStatus::DuplicateTx,
    );

    // 10. SIG_VERIFY.
    let mut bad_sig = VersionedTransaction::from(transfer(&payer, &recipient, 222, bh));
    bad_sig.signatures[0] = Signature::from([3u8; 64]);
    let bad_sig_bytes = wire_tx(&bad_sig);
    retry_active(
        &mut runner,
        &|r, st| r.next_req(st.prefix.slot, st.prefix.bank_id),
        &[&bad_sig_bytes],
        RequestStatus::SigVerify,
    );

    // 11. SANITIZE (unresolved ALT).
    let fake_alt = AddressLookupTableAccount {
        key: Pubkey::new_unique(),
        addresses: vec![Pubkey::new_unique()],
    };
    let v0_msg = v0::Message::try_compile(
        &payer.pubkey(),
        &[system_instruction::transfer(
            &payer.pubkey(),
            &fake_alt.addresses[0],
            10,
        )],
        &[fake_alt],
        bh,
    )
    .unwrap();
    let alt_bytes =
        wire_tx(&VersionedTransaction::try_new(VersionedMessage::V0(v0_msg), &[&payer]).unwrap());
    retry_active(
        &mut runner,
        &|r, st| r.next_req(st.prefix.slot, st.prefix.bank_id),
        &[&alt_bytes],
        RequestStatus::Sanitize,
    );

    // 12. BLACKLISTED (tip payment program).
    let tip_ix = Instruction::new_with_bytes(jito_tip_payment::id(), &[1], vec![]);
    let tip_bytes = wire_tx(&VersionedTransaction::from(
        Transaction::new_signed_with_payer(&[tip_ix], Some(&payer.pubkey()), &[&payer], bh),
    ));
    retry_active(
        &mut runner,
        &|r, st| r.next_req(st.prefix.slot, st.prefix.bank_id),
        &[&tip_bytes],
        RequestStatus::Blacklisted,
    );

    // 13. ALREADY_PROCESSED (resending `good_bytes`).
    retry_active(
        &mut runner,
        &|r, st| r.next_req(st.prefix.slot, st.prefix.bank_id),
        &[&good_bytes],
        RequestStatus::AlreadyProcessed,
    );

    // 17. TRIGGER_NOT_COMMITTED (unknown trigger signature with REQUIRE_TRIGGER).
    let followup_vtx = VersionedTransaction::from(transfer(&payer, &recipient, 2_000, bh));
    let followup_bytes = wire_tx(&followup_vtx);
    retry_active(
        &mut runner,
        &|r, st| {
            let mut req = r.next_req(st.prefix.slot, st.prefix.bank_id);
            req.req_flags = REQ_REQUIRE_TRIGGER;
            req.trigger_signature = [0xAB; 64];
            req
        },
        &[&followup_bytes],
        RequestStatus::TriggerNotCommitted,
    );

    // REQUIRE_TRIGGER with already-committed `good_sig` succeeds and commits after trigger!
    let mut followup_ok = false;
    for _ in 0..10 {
        let st = runner.wait_active_leader();
        let mut req = runner.next_req(st.prefix.slot, st.prefix.bank_id);
        req.req_flags = REQ_REQUIRE_TRIGGER;
        req.trigger_signature = good_sig;
        let res = runner.send_inject(&req, &[&followup_bytes]);
        if res.status() == Some(RequestStatus::Executed) {
            assert_eq!(res.tx(0), Some(TxStatus::CommittedOk));
            followup_ok = true;
            break;
        }
        assert!(
            matches!(
                res.status(),
                Some(RequestStatus::StaleBank | RequestStatus::NotLeader)
            ),
            "unexpected status: {res:?}"
        );
    }
    assert!(
        followup_ok,
        "REQUIRE_TRIGGER with committed trigger must succeed"
    );

    let followup_sig: [u8; 64] = followup_vtx.signatures[0].into();
    let mut followup_commit_seq = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        runner.beat();
        for (_slot, _bank_id, commit_seq, origin, sig) in runner.drain_tx_commits() {
            if sig == followup_sig {
                assert_eq!(origin, ORIGIN_MEV_INJECT);
                followup_commit_seq = Some(commit_seq);
            }
        }
        if followup_commit_seq.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        followup_commit_seq.expect("observed followup TX_COMMIT") > trigger_commit_seq,
        "injected tx with REQUIRE_TRIGGER must commit strictly after trigger"
    );

    // Confirm on-chain balance reflects both injected transfers.
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if rpc
            .get_balance_with_commitment(&recipient, CommitmentConfig::processed())
            .unwrap()
            .value
            >= rent + 3_000
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        rpc.get_balance_with_commitment(&recipient, CommitmentConfig::processed())
            .unwrap()
            .value,
        rent + 3_000
    );

    // Runner kill mid-slot: abruptly drop runner without Goodbye and verify block
    // production continues unaffected.
    let slot_before_kill = rpc.get_slot().unwrap();
    drop(runner);
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if !mev::admin_status().attached && rpc.get_slot().unwrap() >= slot_before_kill + 3 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !mev::admin_status().attached,
        "validator must detach dead runner"
    );
    assert!(
        rpc.get_slot().unwrap() >= slot_before_kill + 3,
        "block production must continue unaffected after runner kill mid-slot"
    );
}

/// Live LocalCluster test: per-slot budget is NOT reset by runner re-attach.
#[test]
#[serial]
fn local_cluster_mev_inject_reattach_preserves_slot_budget() {
    let dir = SocketDir::new("reattach");
    let cluster = start_cluster(&dir.socket(), true, 2);
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let bh = rpc.get_latest_blockhash().unwrap();
    let recipient = Keypair::new().pubkey();

    let mut runner1 = LiveRunner::attach(&dir.socket());
    let st = runner1.wait_active_leader();
    let target_slot = st.prefix.slot;
    let target_bank_id = st.prefix.bank_id;

    // Exhaust the 2-request budget of `target_slot` in session 1.
    for i in 1..=2u64 {
        let tx = wire_tx(&VersionedTransaction::from(transfer(
            &cluster.funding_keypair,
            &recipient,
            i * 100,
            bh,
        )));
        let req = runner1.next_req(target_slot, target_bank_id);
        let res = runner1.send_inject(&req, &[&tx]);
        assert_ne!(res.status(), Some(RequestStatus::RateLimited));
    }
    // 3rd request in session 1 for the same slot is RATE_LIMITED (code 5 checked before STALE_BANK).
    let tx3 = wire_tx(&VersionedTransaction::from(transfer(
        &cluster.funding_keypair,
        &recipient,
        300,
        bh,
    )));
    let req3 = runner1.next_req(target_slot, target_bank_id);
    assert_eq!(
        runner1.send_inject(&req3, &[&tx3]).status(),
        Some(RequestStatus::RateLimited)
    );

    // Drop session 1 and re-attach session 2.
    drop(runner1);
    let deadline = Instant::now() + Duration::from_secs(10);
    while mev::admin_status().attached {
        assert!(Instant::now() < deadline, "timed out waiting for detach");
        thread::sleep(Duration::from_millis(20));
    }
    let mut runner2 = LiveRunner::attach(&dir.socket());
    assert!(runner2.generation > 1);

    // First request in session 2 targeting `target_slot` must STILL be RATE_LIMITED!
    let req_after = runner2.next_req(target_slot, target_bank_id);
    assert_eq!(
        runner2.send_inject(&req_after, &[&tx3]).status(),
        Some(RequestStatus::RateLimited)
    );
}

/// Live LocalCluster test: with `--mev-inject` OFF, inject requests are cleanly
/// rejected as `3 UNSUPPORTED` and never executed.
#[test]
#[serial]
fn local_cluster_mev_inject_off_rejects_cleanly() {
    let dir = SocketDir::new("off");
    let cluster = start_cluster(&dir.socket(), false, 64);
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let bh = rpc.get_latest_blockhash().unwrap();
    let recipient = Keypair::new().pubkey();

    let mut runner = LiveRunner::attach(&dir.socket());
    assert!(!runner.welcome_inject_enabled);
    assert!(!mev::admin_status().inject_enabled);

    let st = runner.wait_active_leader();
    let tx = wire_tx(&VersionedTransaction::from(transfer(
        &cluster.funding_keypair,
        &recipient,
        1_000_000,
        bh,
    )));
    let req = runner.next_req(st.prefix.slot, st.prefix.bank_id);
    let res = runner.send_inject(&req, &[&tx]);
    assert_eq!(res.status(), Some(RequestStatus::Unsupported));
    assert_eq!(
        rpc.get_balance_with_commitment(&recipient, CommitmentConfig::processed())
            .unwrap()
            .value,
        0
    );
}

fn find_probe_so() -> PathBuf {
    if let Some(path) = std::env::var_os("MEV_PROBE_SO") {
        return PathBuf::from(path);
    }
    let stem = "mev_probe_module";
    let name = format!("lib{stem}.so");
    let hashed_prefix = format!("lib{stem}-");
    let exe = std::env::current_exe().unwrap();
    let deps = exe.parent().unwrap();
    for dir in [Some(deps), deps.parent()].into_iter().flatten() {
        let path = dir.join(&name);
        if path.is_file() {
            return path;
        }
    }
    let mut hashed: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(deps)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|file| file.to_str())
                .is_some_and(|file| file.starts_with(&hashed_prefix) && file.ends_with(".so"))
        })
        .filter_map(|path| Some((std::fs::metadata(&path).ok()?.modified().ok()?, path)))
        .collect();
    hashed.sort();
    hashed
        .pop()
        .map(|(_, path)| path)
        .unwrap_or_else(|| panic!("could not locate {name} in {deps:?}"))
}

fn find_mev_runner_bin() -> PathBuf {
    if let Some(path) = std::env::var_os("MEV_RUNNER_BIN") {
        return PathBuf::from(path);
    }
    let exe = std::env::current_exe().unwrap();
    let deps = exe.parent().unwrap();
    let profile_dir = deps.parent().unwrap();
    let bin = profile_dir.join("mev-runner");
    if !bin.is_file() {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut cmd = std::process::Command::new(cargo);
        cmd.args([
            "build",
            "--offline",
            "-p",
            "mev-runner",
            "--bin",
            "mev-runner",
        ]);
        if profile_dir.file_name().and_then(|s| s.to_str()) == Some("release") {
            cmd.arg("--release");
        }
        let status = cmd.status().expect("spawn cargo build -p mev-runner");
        assert!(
            status.success(),
            "cargo build -p mev-runner failed: {status}"
        );
    }
    assert!(bin.is_file(), "mev-runner binary missing at {bin:?}");
    bin
}

/// Real `mev-runner` process + `cdylib` module (`mev-probe-module`) E2E test
/// against a live `LocalCluster`:
/// - `Welcome.capabilities` advertises `WELCOME_CAP_INJECT` (protocol 1.5),
/// - `mev-runner` populates `MevHost` ABI 1.1 (`size = 112`,
///   `MEV_HOST_CAP_INJECT`),
/// - module submits a real signed transfer via `Host::inject`,
/// - module receives `INJECT_RESULT` (`Executed`, `CommittedOk`) and
///   `TX_COMMIT` (`Origin::MevInject`),
/// - transaction lands on-chain and `mev-runner` exits cleanly on `SIGTERM`.
#[test]
#[serial]
fn local_cluster_mev_runner_module_host_inject_end_to_end() {
    let dir = SocketDir::new("runner-mod");
    let cluster = start_cluster(&dir.socket(), true, 64);
    let identity = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&identity).unwrap();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();

    let payer = Keypair::new();
    let recipient = Keypair::new().pubkey();
    let bh = rpc.get_latest_blockhash().unwrap();
    let fund_tx = transfer(
        &cluster.funding_keypair,
        &payer.pubkey(),
        rent + 50_000_000,
        bh,
    );
    rpc.send_and_confirm_transaction(&fund_tx).unwrap();

    let bh = rpc.get_latest_blockhash().unwrap();
    let transfer_lamports = rent + 5_000;
    let injected_vtx =
        VersionedTransaction::from(transfer(&payer, &recipient, transfer_lamports, bh));
    let tx_file = dir.0.join("inject_tx.bin");
    std::fs::write(&tx_file, wire_tx(&injected_vtx)).unwrap();

    let out_dir = dir.0.join("probe_out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let runner_bin = find_mev_runner_bin();
    let probe_so = find_probe_so();

    let mut child = std::process::Command::new(&runner_bin)
        .arg("--socket")
        .arg(dir.socket())
        .arg("--module")
        .arg(&probe_so)
        .arg("--idle")
        .arg("park:1000")
        .arg("--stats-secs")
        .arg("0")
        .arg("--set")
        .arg(format!("inject_out_dir={}", out_dir.display()))
        .arg("--set")
        .arg(format!("inject_tx_file={}", tx_file.display()))
        .arg("--set")
        .arg("inject_wait_sub=1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("spawn mev-runner");

    struct KillOnDrop(Option<std::process::Child>);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
    let mut guard = KillOnDrop(Some(child));

    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Some(status) = guard.0.as_mut().unwrap().try_wait().unwrap() {
            panic!("mev-runner exited prematurely with {status}");
        }
        if out_dir.join("host_caps").exists()
            && out_dir.join("inject_sent").exists()
            && out_dir.join("inject_result").exists()
            && out_dir.join("inject_tx_commit").exists()
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    assert!(
        out_dir.join("host_caps").exists(),
        "timed out waiting for probe host_caps"
    );
    let caps = std::fs::read_to_string(out_dir.join("host_caps")).unwrap();
    assert_eq!(
        caps.trim(),
        "size=120 abi_version=0x00010002 capabilities=0x3 inject_enabled=1 gate_enabled=1"
    );
    assert!(
        !out_dir.join("inject_send_err").exists(),
        "unexpected Host::inject error: {:?}",
        std::fs::read_to_string(out_dir.join("inject_send_err"))
    );
    assert!(
        out_dir.join("inject_result").exists(),
        "timed out waiting for Executed INJECT_RESULT"
    );
    let result = std::fs::read_to_string(out_dir.join("inject_result")).unwrap();
    assert!(
        result.contains("status=Some(Executed)") && result.contains("tx0=Some(CommittedOk)"),
        "unexpected inject_result: {result}"
    );
    assert!(
        out_dir.join("inject_tx_commit").exists(),
        "timed out waiting for Origin::MevInject TX_COMMIT"
    );
    let commit = std::fs::read_to_string(out_dir.join("inject_tx_commit")).unwrap();
    assert!(
        commit.contains("err_code=0 origin=MevInject"),
        "unexpected inject_tx_commit: {commit}"
    );

    let balance_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < balance_deadline {
        if rpc
            .get_balance_with_commitment(&recipient, CommitmentConfig::processed())
            .unwrap()
            .value
            >= transfer_lamports
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        rpc.get_balance_with_commitment(&recipient, CommitmentConfig::processed())
            .unwrap()
            .value,
        transfer_lamports
    );

    // Cleanly stop `mev-runner` via SIGTERM and verify exit code 0 + detach.
    child = guard.0.take().unwrap();
    // SAFETY: sending SIGTERM to our live child process.
    let rc = unsafe { nix::libc::kill(child.id() as nix::libc::pid_t, nix::libc::SIGTERM) };
    assert_eq!(rc, 0);
    let exit_deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < exit_deadline,
            "timed out waiting for mev-runner SIGTERM exit"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0), "mev-runner exit status: {status}");

    let detach_deadline = Instant::now() + Duration::from_secs(10);
    while mev::admin_status().attached {
        assert!(
            Instant::now() < detach_deadline,
            "timed out waiting for validator detach after Goodbye"
        );
        thread::sleep(Duration::from_millis(20));
    }
}
