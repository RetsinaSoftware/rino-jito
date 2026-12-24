//! End-to-end LocalCluster verification of the WP5 early/deshred transaction
//! feed (`KIND_DESHRED_WIRE_TX` via `solComplDataSet` on the dedicated
//! `deshred_ring_id`).
//!
//! Spawns a 2-validator `LocalCluster`:
//! - Node 0 (leader, majority stake, `mev: None`): produces blocks and shreds
//!   with MEV completely off.
//! - Node 1 (follower, `mev: Some(...)`, `rpc_config.full_api = false`):
//!   receives Turbine shreds from Node 0 -> `WindowService` ->
//!   `CompletedDataSetsService` (`solComplDataSet`, spawned solely because
//!   `config.mev.is_some()`).
//!
//! Proves:
//! 1. Protocol 1.4 `Welcome` advertises `deshred_ring_id == FIRST_POOL_RING`.
//! 2. `WANT_DESHRED = 0` emits zero deshred records while normal transactions
//!    still commit.
//! 3. `SUB_WANT_DESHRED | SUB_DESHRED_ALL` delivers BOTH legacy and V0/ALT
//!    `VersionedTransaction`s via `KIND_DESHRED_WIRE_TX` on `deshred_ring_id`
//!    (with exact canonical bincode wire bytes, `DESHRED_ENTRY_FRAMED`,
//!    `commit_seq == 0`, `bank_id == 0`, valid shred bounds, simple votes
//!    skipped, and ALT-hidden recipients admitted even with an unrelated key
//!    filter).
//! 4. `SUB_DESHRED_ALL` without `SUB_WANT_DESHRED` is rejected cleanly by the
//!    live validator control server.

#![cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use {
    mev_api::{
        access::Store64,
        control::{
            DetachReason, Frame, Goodbye, Hello, encode_subscribe_frame, parse_header,
            subscribe_frame_len,
        },
        epoch::FeedPoll,
        layout::FIRST_POOL_RING,
        shm::{RunnerControl, RunnerRegions, RunnerRing},
        wire::{
            DESHRED_ENTRY_FRAMED, FeedRecord, KIND_DESHRED_WIRE_TX, KIND_SUBSCRIPTION_ACTIVE,
            SUB_DESHRED_ALL, SUB_WANT_DESHRED, SubscribeHeader,
        },
    },
    nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg},
    serial_test::serial,
    solana_address_lookup_table_interface::instruction as alt_ix,
    solana_commitment_config::CommitmentConfig,
    solana_core::{
        mev::{self, MevConfig},
        validator::ValidatorConfig,
    },
    solana_keypair::Keypair,
    solana_local_cluster::{
        cluster::Cluster,
        local_cluster::{ClusterConfig, LocalCluster},
    },
    solana_message::{AddressLookupTableAccount, Message, VersionedMessage, v0},
    solana_net_utils::SocketAddrSpace,
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_signer::Signer,
    solana_system_interface::instruction as system_instruction,
    solana_transaction::{Transaction, versioned::VersionedTransaction},
    std::{
        collections::HashMap,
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
const FEED_RING_BYTES: u64 = 1 << 20;
const STEP_TIMEOUT: Duration = Duration::from_secs(90);

struct SocketDir(PathBuf);

impl SocketDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("mev-deshred-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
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
    deshred_ring_id: u32,
    regions: RunnerRegions,
    control: RunnerControl,
    beats: u64,
}

impl LiveRunner {
    fn connect_and_attach(socket: &Path) -> Self {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.set_read_timeout(Some(STEP_TIMEOUT)).unwrap();
        let mut hello = vec![0u8; Hello::FRAME_BYTES];
        Hello::new(std::process::id())
            .encode_frame(&mut hello)
            .unwrap();
        stream.write_all(&hello).unwrap();

        let (frame, mut fds) = read_first_with_fds(&mut stream);
        let Frame::Welcome(welcome) = Frame::parse(&frame).unwrap() else {
            panic!("expected Welcome frame");
        };
        welcome.validate().unwrap();
        assert_eq!(fds.len(), 2, "expected V and R memfds via SCM_RIGHTS");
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

        let mut runner = Self {
            stream,
            generation: welcome.generation,
            deshred_ring_id: welcome.deshred_ring_id,
            regions,
            control,
            beats: 0,
        };
        wait_until("MEV session attached", STEP_TIMEOUT, || {
            runner.beat();
            let status = mev::admin_status();
            status.attached && status.generation == runner.generation
        });
        runner
    }

    fn beat(&mut self) {
        self.beats = self.beats.wrapping_add(1);
        self.control.heartbeat.store_relaxed(self.beats);
    }

    fn ring(&self, ring_id: u32) -> RunnerRing {
        self.regions.take_ring(ring_id).unwrap()
    }

    fn subscribe(&mut self, sub_version: u64, flags: u32, accounts: &[[u8; 32]]) {
        let header = SubscribeHeader {
            sub_version,
            flags,
            max_account_bytes: u32::MAX,
            num_owner_programs: 0,
            num_accounts: accounts.len() as u32,
        };
        let mut frame = vec![0u8; subscribe_frame_len(0, accounts.len()).unwrap()];
        let len =
            encode_subscribe_frame(&mut frame, self.generation, &header, &[], accounts).unwrap();
        self.stream.write_all(&frame[..len]).unwrap();
    }

    fn send_invalid_deshred_all_without_want(&mut self, sub_version: u64) {
        let header = SubscribeHeader {
            sub_version,
            flags: SUB_WANT_DESHRED | SUB_DESHRED_ALL,
            max_account_bytes: u32::MAX,
            num_owner_programs: 0,
            num_accounts: 0,
        };
        let mut frame = vec![0u8; subscribe_frame_len(0, 0).unwrap()];
        let len = encode_subscribe_frame(&mut frame, self.generation, &header, &[], &[]).unwrap();
        // Flip flags at byte offset 24 (8B FrameHeader + 8B generation + 8B sub_version)
        // to SUB_DESHRED_ALL without SUB_WANT_DESHRED.
        frame[24..28].copy_from_slice(&SUB_DESHRED_ALL.to_le_bytes());
        self.stream.write_all(&frame[..len]).unwrap();
    }

    fn read_frame(&mut self) -> Option<Vec<u8>> {
        let mut header = [0u8; 8];
        if self.stream.read_exact(&mut header).is_err() {
            return None;
        }
        let head = parse_header(&header).unwrap();
        let mut frame = header.to_vec();
        frame.resize(8 + head.payload_len(), 0);
        if self.stream.read_exact(&mut frame[8..]).is_err() {
            return None;
        }
        Some(frame)
    }

    fn goodbye(&mut self) {
        let mut frame = vec![0u8; Goodbye::FRAME_BYTES];
        Goodbye {
            generation: self.generation,
        }
        .encode_frame(&mut frame)
        .unwrap();
        let _ = self.stream.write_all(&frame);
    }
}

fn read_first_with_fds(stream: &mut UnixStream) -> (Vec<u8>, Vec<OwnedFd>) {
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
    assert!(read > 0, "control socket closed before Welcome");
    let fds = raw_fds
        .into_iter()
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
        .collect();
    if read < 8 {
        stream.read_exact(&mut header[read..]).unwrap();
    }
    let head = parse_header(&header).unwrap();
    let mut frame = header.to_vec();
    frame.resize(8 + head.payload_len(), 0);
    stream.read_exact(&mut frame[8..]).unwrap();
    (frame, fds)
}

fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn drain_records(ring: &mut RunnerRing) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        match ring.poll().unwrap() {
            FeedPoll::Record(view) => {
                out.push((view.header().kind, view.payload().to_vec()));
            }
            FeedPoll::Loss(_) => {}
            FeedPoll::Empty | FeedPoll::Inactive | FeedPoll::Stale => break,
        }
    }
    ring.mirror_tail();
    out
}

fn wait_subscription_active(runner: &mut LiveRunner, events: &mut RunnerRing) {
    wait_until("SUBSCRIPTION_ACTIVE", STEP_TIMEOUT, || {
        runner.beat();
        drain_records(events)
            .into_iter()
            .any(|(kind, _)| kind == KIND_SUBSCRIPTION_ACTIVE)
    });
}

fn send_and_confirm_versioned(rpc: &RpcClient, runner: &mut LiveRunner, tx: &VersionedTransaction) {
    runner.beat();
    let sig = rpc.send_transaction(tx).unwrap();
    wait_until("transaction confirmation", STEP_TIMEOUT, || {
        runner.beat();
        rpc.confirm_transaction_with_commitment(&sig, CommitmentConfig::confirmed())
            .map(|r| r.value)
            .unwrap_or(false)
    });
}

#[test]
#[serial]
fn mev_deshred_wire_tx_end_to_end() {
    let sock_dir = SocketDir::new();
    let socket = sock_dir.socket();

    // Node 0: leader (majority stake) with MEV OFF.
    let mut leader_cfg = ValidatorConfig::default_for_test();
    leader_cfg.mev = None;

    // Node 1: follower with MEV ON and full RPC API OFF (proving solComplDataSet
    // spawns solely because config.mev.is_some()).
    let mev_config = MevConfig {
        feed_rings: Some(FEED_RINGS),
        feed_ring_bytes: FEED_RING_BYTES,
        ..MevConfig::new(socket.clone())
    };
    let mut follower_cfg = ValidatorConfig::default_for_test();
    follower_cfg.rpc_config.full_api = false;
    follower_cfg.mev = Some(mev_config);

    let mut cluster_config = ClusterConfig {
        node_stakes: vec![NODE_STAKE * 100, NODE_STAKE],
        validator_configs: vec![leader_cfg, follower_cfg],
        ..ClusterConfig::default()
    };
    let cluster = LocalCluster::new(&mut cluster_config, SocketAddrSpace::Unspecified);
    let leader_id = *cluster.entry_point_info.pubkey();
    let rpc = cluster.build_rpc_client(&leader_id).unwrap();
    let payer = &cluster.funding_keypair;

    // Wait for follower's MEV control socket to accept.
    wait_until("MEV host accepting", STEP_TIMEOUT, || {
        mev::admin_status().accepting
    });
    let mut runner = LiveRunner::connect_and_attach(&socket);
    assert_eq!(
        runner.deshred_ring_id, FIRST_POOL_RING,
        "Protocol 1.4 Welcome must advertise dedicated deshred_ring_id"
    );

    let mut events = runner.ring(mev_api::layout::RING_EVENTS);
    let mut deshred_ring = runner.ring(runner.deshred_ring_id);

    // ------------------------------------------------------------------
    // Phase 1: WANT_DESHRED = 0 -> zero deshred records emitted.
    // ------------------------------------------------------------------
    runner.subscribe(1, 0, &[]);
    wait_subscription_active(&mut runner, &mut events);
    assert!(!mev::deshred_wanted());

    let quiet_recipient = Keypair::new().pubkey();
    let rent = rpc.get_minimum_balance_for_rent_exemption(0).unwrap();
    let blockhash = rpc.get_latest_blockhash().unwrap();
    let quiet_tx = VersionedTransaction::from(Transaction::new_signed_with_payer(
        &[system_instruction::transfer(
            &payer.pubkey(),
            &quiet_recipient,
            rent + 100,
        )],
        Some(&payer.pubkey()),
        &[payer],
        blockhash,
    ));
    send_and_confirm_versioned(&rpc, &mut runner, &quiet_tx);
    // Give TVU/solComplDataSet a few slots to observe the block.
    let target_slot = rpc.get_slot().unwrap() + 3;
    wait_until("slots advance under WANT_DESHRED=0", STEP_TIMEOUT, || {
        runner.beat();
        rpc.get_slot().unwrap_or(0) >= target_slot
    });
    let quiet_deshred: Vec<_> = drain_records(&mut deshred_ring)
        .into_iter()
        .filter(|(kind, _)| *kind == KIND_DESHRED_WIRE_TX)
        .collect();
    assert!(
        quiet_deshred.is_empty(),
        "WANT_DESHRED=0 must emit zero deshred records, got {}",
        quiet_deshred.len()
    );

    // ------------------------------------------------------------------
    // Phase 2: Create & extend an on-chain Address Lookup Table (ALT),
    // then subscribe with SUB_WANT_DESHRED | SUB_DESHRED_ALL and an
    // unrelated account filter, and send BOTH a legacy tx and a V0/ALT tx.
    // ------------------------------------------------------------------
    let alt_recipient = Keypair::new().pubkey();
    let legacy_recipient = Keypair::new().pubkey();
    let recent_slot = rpc
        .get_slot_with_commitment(CommitmentConfig::confirmed())
        .unwrap();
    // Wait until the cluster advances past `recent_slot` so `recent_slot` is
    // guaranteed to be present in the `SlotHashes` sysvar for CreateLookupTable.
    wait_until(
        "slot past recent_slot for ALT creation",
        STEP_TIMEOUT,
        || {
            runner.beat();
            rpc.get_slot_with_commitment(CommitmentConfig::processed())
                .unwrap_or(0)
                > recent_slot
        },
    );
    let (create_ix, alt_address) =
        alt_ix::create_lookup_table(payer.pubkey(), payer.pubkey(), recent_slot);
    let extend_ix = alt_ix::extend_lookup_table(
        alt_address,
        payer.pubkey(),
        Some(payer.pubkey()),
        vec![alt_recipient],
    );
    let blockhash = rpc.get_latest_blockhash().unwrap();
    let alt_setup_tx = VersionedTransaction::from(Transaction::new_signed_with_payer(
        &[create_ix, extend_ix],
        Some(&payer.pubkey()),
        &[payer],
        blockhash,
    ));
    send_and_confirm_versioned(&rpc, &mut runner, &alt_setup_tx);
    // Wait a couple slots so the newly extended ALT is active for lookup.
    let alt_active_slot = rpc.get_slot().unwrap() + 2;
    wait_until("ALT activation slot", STEP_TIMEOUT, || {
        runner.beat();
        rpc.get_slot().unwrap_or(0) >= alt_active_slot
    });

    // Subscribe with SUB_WANT_DESHRED | SUB_DESHRED_ALL and an unrelated key
    // filter so we prove SUB_DESHRED_ALL delivers both legacy and ALT-hidden V0 txs.
    let unrelated_key = Pubkey::new_unique();
    runner.subscribe(
        2,
        SUB_WANT_DESHRED | SUB_DESHRED_ALL,
        &[unrelated_key.to_bytes()],
    );
    wait_subscription_active(&mut runner, &mut events);
    assert!(mev::deshred_wanted());
    // Drain any prior records.
    drain_records(&mut deshred_ring);

    // Build and send legacy tx + V0/ALT tx.
    let blockhash = rpc.get_latest_blockhash().unwrap();
    let legacy_tx = VersionedTransaction::try_new(
        VersionedMessage::Legacy(Message::new_with_blockhash(
            &[system_instruction::transfer(
                &payer.pubkey(),
                &legacy_recipient,
                rent + 222,
            )],
            Some(&payer.pubkey()),
            &blockhash,
        )),
        &[payer],
    )
    .unwrap();

    let alt_account = AddressLookupTableAccount {
        key: alt_address,
        addresses: vec![alt_recipient],
    };
    let v0_msg = v0::Message::try_compile(
        &payer.pubkey(),
        &[system_instruction::transfer(
            &payer.pubkey(),
            &alt_recipient,
            rent + 333,
        )],
        &[alt_account],
        blockhash,
    )
    .unwrap();
    assert!(
        !v0_msg.address_table_lookups.is_empty(),
        "V0 transaction must reference the ALT"
    );
    let v0_tx = VersionedTransaction::try_new(VersionedMessage::V0(v0_msg), &[payer]).unwrap();

    let legacy_sig = legacy_tx.signatures[0];
    let v0_sig = v0_tx.signatures[0];
    let legacy_sig_bytes = *legacy_sig.as_array();
    let v0_sig_bytes = *v0_sig.as_array();
    rpc.send_transaction(&legacy_tx).unwrap();
    rpc.send_transaction(&v0_tx).unwrap();

    let mut seen_deshred: HashMap<[u8; 64], VersionedTransaction> = HashMap::new();
    wait_until(
        "both legacy and V0/ALT txs on KIND_DESHRED_WIRE_TX",
        STEP_TIMEOUT,
        || {
            runner.beat();
            for (kind, payload) in drain_records(&mut deshred_ring) {
                assert_eq!(
                    kind, KIND_DESHRED_WIRE_TX,
                    "dedicated deshred ring must only carry KIND_DESHRED_WIRE_TX"
                );
                let FeedRecord::DeshredWireTx(view) =
                    FeedRecord::parse_exact(kind, &payload).unwrap()
                else {
                    panic!("expected DeshredWireTx");
                };
                assert_eq!(view.fixed.prefix.commit_seq, 0);
                assert_eq!(view.fixed.prefix.bank_id, 0);
                assert!(view.fixed.shred_start < view.fixed.shred_end_exclusive);
                assert_eq!(view.fixed.deshred_flags, DESHRED_ENTRY_FRAMED);
                let decoded: VersionedTransaction = bincode::deserialize(view.wire()).unwrap();
                let sig_bytes = *decoded.signatures[0].as_array();
                assert_eq!(view.fixed.signature, sig_bytes);
                // Simple vote transactions must never appear on the deshred ring.
                assert!(
                    !decoded
                        .message
                        .static_account_keys()
                        .contains(&solana_sdk_ids::vote::id())
                        || decoded.message.instructions().len() > 2,
                    "unexpected simple vote tx on deshred ring: {}",
                    decoded.signatures[0]
                );
                seen_deshred.insert(sig_bytes, decoded);
            }
            seen_deshred.contains_key(&legacy_sig_bytes) && seen_deshred.contains_key(&v0_sig_bytes)
        },
    );

    assert_eq!(seen_deshred.get(&legacy_sig_bytes), Some(&legacy_tx));
    assert_eq!(seen_deshred.get(&v0_sig_bytes), Some(&v0_tx));

    // Confirm both txs also committed on-chain.
    for sig in [legacy_sig, v0_sig] {
        wait_until("tx confirmed on chain", STEP_TIMEOUT, || {
            runner.beat();
            rpc.confirm_transaction_with_commitment(&sig, CommitmentConfig::confirmed())
                .map(|r| r.value)
                .unwrap_or(false)
        });
    }

    // ------------------------------------------------------------------
    // Phase 3: SUB_DESHRED_ALL without SUB_WANT_DESHRED is rejected cleanly
    // by the live validator control server.
    // ------------------------------------------------------------------
    runner.send_invalid_deshred_all_without_want(3);
    if let Some(frame) = runner.read_frame() {
        let parsed = Frame::parse(&frame).unwrap();
        assert!(
            matches!(
                parsed,
                Frame::Detach(detach) if detach.reason() == Some(DetachReason::ProtocolFault)
            ),
            "expected ProtocolFault detach for SUB_DESHRED_ALL without SUB_WANT_DESHRED, got \
             {parsed:?}"
        );
    }
    wait_until("session detached after invalid flags", STEP_TIMEOUT, || {
        !mev::admin_status().attached && !mev::deshred_wanted()
    });
    runner.goodbye();
    drop(cluster);
}
