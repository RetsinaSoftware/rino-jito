//! Replay's MEV lifecycle decisions (design 18.5) through its own private
//! decision code: `insert_new_banks` (the write section of
//! `generate_new_bank_forks`), the `InsertBank` controller handler and the
//! hard-dead notification. A real host is installed and a real runner reads
//! ring 3 with the WP1 consumer (`mev-host/tests/common`).
//!
//! Each test runs in a child process of this test binary (`--exact` on its
//! own name, selected by `MEV_REPLAY_TEST_CHILD`), so the process-wide
//! installation sees no other test's banks.
//!
//! `insert_new_banks` reports its rejections after its bank forks guard is
//! released (design 24.4): a test takes the write lock from inside each
//! report. For the `InsertBank` handler that order is established by the
//! code, not measured here; contention is tested separately on a held ring 3.
#![allow(clippy::arithmetic_side_effects)]

use {
    super::{
        BlockId, BlockstoreProcessorError, DeadSlotContext, DeadSlotDuplicateContext,
        MigrationStatus, ProcessBankForksContext, ReplayStage, ReplayStageError, Slot,
        dead_slots::{DeadSlotLogLevel, DeadSlotNotifications, mark_hard_dead_slot_notifications},
        mark_replay_dead_slot,
        mev_replay_candidates::{
            INLINE_NEW_BANK_CANDIDATES, NewBankCandidates, insert_new_banks,
            insert_new_banks_reporting,
        },
        process_soft_dead_slots,
    },
    crate::{
        consensus::progress_map::{DeadSlotReason, ForkProgress, ProgressMap},
        mev::test_fixture as common,
        repair::cluster_slot_state_verifier::{DuplicateSlotsToRepair, PurgeRepairSlotCounter},
    },
    agave_votor_messages::{
        certificate::{CertSignature, GenesisCert},
        consensus_message::Block,
    },
    common::*,
    crossbeam_channel::{bounded, unbounded},
    mev_api::{
        layout::RING_EVENTS,
        shm::RunnerRing,
        wire::{
            BankEvent,
            BankEventKind::{self, Created, Dead, Discarded},
            FeedRecord, KIND_BANK_EVENT, KIND_SUBSCRIPTION_ACTIVE, SUB_FULL_WRITE_SET,
        },
    },
    mev_host::Host,
    solana_bls_signatures::{BLS_SIGNATURE_AFFINE_SIZE, Signature as BLSSignature},
    solana_hash::Hash,
    solana_leader_schedule::SlotLeader,
    solana_ledger::{
        blockstore::Blockstore, get_tmp_ledger_path_auto_delete,
        leader_schedule_cache::LeaderScheduleCache,
    },
    solana_runtime::{
        bank::Bank,
        bank_forks::BankForks,
        bank_forks_controller::BankForksCommand,
        genesis_utils::create_genesis_config,
        transaction_execution::{TransactionStatusMessage, TransactionStatusSender},
    },
    std::{
        collections::HashMap,
        process::Command,
        sync::{Arc, RwLock},
        thread,
    },
};

const CHILD: &str = "MEV_REPLAY_TEST_CHILD";

fn isolated(name: &str, body: impl FnOnce()) {
    match std::env::var(CHILD) {
        Ok(child) if child == name => body(),
        Ok(_) => {}
        Err(_) => {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!("replay_stage::mev_replay_tests::{name}"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, name)
                .status()
                .unwrap();
            assert!(status.success(), "{name} failed in its child: {status}");
        }
    }
}

/// The installed host and an attached runner's ring 3.
struct Feed {
    _dir: TestDir,
    host: Arc<Host>,
    _runner: Runner,
    events: RunnerRing,
}

impl Feed {
    fn start() -> Self {
        let dir = TestDir::new();
        let host = start(config(&dir));
        mev_host::install(&host);
        let mut runner = attach(&host, &dir.socket());
        let mut events = runner.ring(RING_EVENTS);
        runner.subscribe_with(1, SUB_FULL_WRITE_SET, u32::MAX, &[], &[]);
        wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
        wait_until("the hook gate", mev_host::enabled);
        Self {
            _dir: dir,
            host,
            _runner: runner,
            events,
        }
    }

    /// `(kind, slot, bank_id, parent_slot, parent_bank_id)` of every
    /// `BANK_EVENT` available now, sorted.
    fn events(&mut self) -> Vec<Ids> {
        let mut found = drain(&mut self.events)
            .into_iter()
            .filter_map(|item| match item {
                Item::Record { kind, payload, .. } if kind == KIND_BANK_EVENT => {
                    match FeedRecord::parse_exact(KIND_BANK_EVENT, &payload).unwrap() {
                        FeedRecord::BankEvent(event) => Some(event_ids(&event)),
                        _ => panic!("not a BANK_EVENT"),
                    }
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        found.sort_unstable();
        found
    }

    fn contention(&self) -> u64 {
        self.host.status().totals.events_contention
    }

    fn finish(self) {
        mev_host::uninstall();
        self.host.shutdown();
    }
}

type Ids = (u8, u64, u64, u64, u64);

fn event_ids(event: &BankEvent) -> Ids {
    (
        event.event,
        event.prefix.slot,
        event.prefix.bank_id,
        event.parent_slot,
        event.parent_bank_id,
    )
}

/// The event `kind` for `bank` with its real parent `parent`.
fn ids(kind: BankEventKind, bank: &Bank, parent: &Bank) -> Ids {
    (
        kind.to_wire(),
        bank.slot(),
        u64::from(bank.bank_id()),
        parent.slot(),
        u64::from(parent.bank_id()),
    )
}

fn sorted(mut ids: Vec<Ids>) -> Vec<Ids> {
    ids.sort_unstable();
    ids
}

/// Real bank forks rooted at a frozen genesis bank.
fn forks() -> (Arc<RwLock<BankForks>>, Arc<Bank>) {
    let genesis = create_genesis_config(1_000_000_000);
    let forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
    let bank0 = forks.read().unwrap().root_bank();
    bank0.freeze();
    (forks, bank0)
}

fn child(parent: &Arc<Bank>, slot: u64) -> Bank {
    Bank::new_from_parent(Arc::clone(parent), SlotLeader::default(), slot)
}

fn insert(forks: &RwLock<BankForks>, bank: Bank) -> Arc<Bank> {
    forks
        .write()
        .unwrap()
        .insert(bank)
        .clone_without_scheduler()
}

/// `generate_new_bank_forks`'s write section: each refusal (below root,
/// occupied slot, missing parent) is one DISCARDED with the candidate's
/// real ids; accepted candidates (with and without a replay offset) and
/// the retained bank of an occupied slot get no event; the purge and the
/// progress record of an offset candidate are as without a session. Without
/// a session the same decisions record nothing.
#[test]
fn new_bank_refusals_are_discarded_once() {
    isolated("new_bank_refusals_are_discarded_once", || {
        let mut feed = Feed::start();
        let (forks, bank0) = forks();
        let bank1 = insert(&forks, child(&bank0, 1));
        bank1.freeze();
        let bank2 = insert(&forks, child(&bank1, 2));
        bank2.freeze();
        let _removed = forks.write().unwrap().set_root(2, None, None);
        assert!(forks.read().unwrap().get(1).is_none());
        let outside = Arc::new(child(&bank2, 9)); // never inserted
        outside.freeze();

        let below_root = child(&bank0, 1);
        let occupied = child(&bank1, 2);
        let orphan = child(&outside, 10);
        let accepted = child(&bank2, 3);
        let with_offset = child(&bank2, 4);
        let expected = sorted(vec![
            ids(Discarded, &below_root, &bank0),
            ids(Discarded, &occupied, &bank1),
            ids(Discarded, &orphan, &outside),
        ]);
        let (accepted_id, offset_id) = (accepted.bank_id(), with_offset.bank_id());
        let new_banks = HashMap::from([
            (1, (below_root, None)),
            (2, (occupied, None)),
            (10, (orphan, None)),
            (3, (accepted, None)),
            (4, (with_offset, Some(7))),
        ]);
        let (sender, purges) = unbounded();
        let sender = TransactionStatusSender {
            sender,
            dependency_tracker: None,
        };
        let mut progress = ProgressMap::default();
        feed.events();
        insert_new_banks(&forks, new_banks, &mut progress, Some(&sender)).unwrap();
        assert_eq!(feed.events(), expected);
        let forks_now = forks.read().unwrap();
        assert_eq!(forks_now.get(3).unwrap().bank_id(), accepted_id);
        assert_eq!(forks_now.get(4).unwrap().bank_id(), offset_id);
        assert_eq!(
            forks_now.get(2).unwrap().bank_id(),
            bank2.bank_id(),
            "retained"
        );
        assert!(forks_now.get(1).is_none() && forks_now.get(10).is_none());
        drop(forks_now);
        assert_eq!(progress.len(), 1);
        assert_eq!(
            progress
                .get(&4)
                .unwrap()
                .replay_progress
                .read()
                .unwrap()
                .num_shreds,
            7
        );
        assert_eq!(purges.try_iter().count(), 1);

        // Without a session: the same refusal, nothing recorded.
        mev_host::uninstall();
        let new_banks = HashMap::from([(2, (child(&bank1, 2), None))]);
        feed.events();
        let mut reported = 0;
        insert_new_banks_reporting(&forks, new_banks, &mut progress, None, |_| {
            reported += 1;
        })
        .unwrap();
        assert_eq!(reported, 0, "nothing is copied or reported");
        assert_eq!(
            forks.read().unwrap().get(2).unwrap().bank_id(),
            bank2.bank_id()
        );
        assert!(feed.events().is_empty());
        feed.host.shutdown();
    });
}

/// A purge send error after earlier successes. Roles follow the map's own
/// iteration order (the order `insert_new_banks` walks; the map is never
/// structurally changed, offsets are set in place): the first candidate
/// has no offset and is inserted; the second has an offset whose purge a
/// rendezvous receiver accepts, so it is inserted with its progress; the
/// third has an offset whose purge finds the receiver gone (a zero-capacity
/// send cannot complete without a receiver), so it fails; the rest are
/// still pending. Result: the original error naming the third slot, the
/// two insertions kept without an event and the offset progress retained,
/// and the failing and every pending candidate discarded exactly once by
/// its real ids, with no progress.
#[test]
fn purge_error_discards_current_and_pending() {
    isolated("purge_error_discards_current_and_pending", || {
        let mut feed = Feed::start();
        let (forks, bank0) = forks();
        let mut new_banks = (1..=6)
            .map(|slot| (slot, (child(&bank0, slot), None)))
            .collect::<HashMap<_, _>>();
        let order = new_banks.keys().copied().collect::<Vec<_>>();
        let id_of = |slot: &u64| ids(Discarded, &new_banks[slot].0, &bank0);
        let all = order
            .iter()
            .map(|slot| (*slot, id_of(slot)))
            .collect::<Vec<_>>();
        let (inserted_plain, inserted_offset, failing) = (order[0], order[1], order[2]);
        for (index, slot) in order.iter().enumerate().skip(1) {
            // The pending ones alternate, so both kinds are dropped.
            if index <= 2 || index % 2 == 1 {
                new_banks.get_mut(slot).unwrap().1 = Some(10 + *slot);
            }
        }

        let (sender, receiver) = bounded(0);
        let sender = TransactionStatusSender {
            sender,
            dependency_tracker: None,
        };
        let mut progress = ProgressMap::default();
        feed.events();
        let result = thread::scope(|scope| {
            let accepted = scope.spawn(move || {
                // Exactly one purge, then the receiver is gone.
                receiver.recv().unwrap()
            });
            let result = insert_new_banks(&forks, new_banks, &mut progress, Some(&sender));
            let TransactionStatusMessage::PurgeTransactionHistory { slot, .. } =
                accepted.join().unwrap()
            else {
                panic!("not a purge");
            };
            assert_eq!(slot, inserted_offset);
            result
        });
        let Err(ReplayStageError::PurgeTransactionHistory { slot, .. }) = result else {
            panic!("expected the purge error, got {result:?}");
        };
        assert_eq!(slot, failing);

        let forks_now = forks.read().unwrap();
        let mut expected = Vec::new();
        for (slot, ids) in &all {
            if [inserted_plain, inserted_offset].contains(slot) {
                assert_eq!(u64::from(forks_now.get(*slot).unwrap().bank_id()), ids.2);
            } else {
                assert!(forks_now.get(*slot).is_none());
                assert!(!progress.contains_key(slot));
                expected.push(*ids);
            }
        }
        drop(forks_now);
        assert!(!progress.contains_key(&inserted_plain));
        let offset_progress = progress.get(&inserted_offset).unwrap();
        assert_eq!(
            offset_progress.replay_progress.read().unwrap().num_shreds,
            10 + inserted_offset
        );
        assert_eq!(expected.len(), 4);
        assert_eq!(feed.events(), sorted(expected));
        feed.finish();
    });
}

/// Design 24.4 on a batch larger than the inline storage, through the
/// production write section and report pass: 39 candidates, of which three
/// find their slot occupied (the retained banks keep their own ids), eight
/// have a parent bank forks does not hold, and 28 are inserted (four after
/// a purge). Exactly the eleven rejected candidates are reported, each once
/// by its real ids, and every report runs while this thread holds no bank
/// forks guard: the report takes the write lock itself, then publishes.
///
/// Storage: up to `INLINE_NEW_BANK_CANDIDATES` ids are held inline; a
/// larger batch takes one allocation of exactly its size, and the pass that
/// keeps the discarded ids does not move them.
#[test]
fn large_batch_reports_after_the_guard_is_released() {
    isolated("large_batch_reports_after_the_guard_is_released", || {
        let mut feed = Feed::start();
        let (forks, bank0) = forks();

        let batch = |len: usize| {
            (0..len as u64)
                .map(|index| (50 + index, (child(&bank0, 50 + index), None)))
                .collect::<HashMap<_, _>>()
        };
        for (len, spilled) in [
            (1, false),
            (INLINE_NEW_BANK_CANDIDATES, false),
            (INLINE_NEW_BANK_CANDIDATES + 1, true),
            (39, true),
        ] {
            let new_banks = batch(len);
            let mut candidates = NewBankCandidates::snapshot(&new_banks);
            assert_eq!(candidates.0.len(), len);
            assert_eq!(candidates.0.spilled(), spilled, "{len}");
            assert_eq!(
                candidates.0.capacity(),
                len.max(INLINE_NEW_BANK_CANDIDATES),
                "exactly sized"
            );
            let storage = candidates.0.as_ptr();
            // None was inserted: all are kept, where they are.
            candidates.retain_discarded(&forks);
            assert_eq!(candidates.0.len(), len);
            assert_eq!(candidates.0.as_ptr(), storage);
            assert_eq!(candidates.0.spilled(), spilled);
            // Keep ring 3 empty of these banks' CREATED events.
            feed.events();
        }

        let retained = (1..=3)
            .map(|slot| insert(&forks, child(&bank0, slot)))
            .collect::<Vec<_>>();
        let outside = Arc::new(child(&bank0, 4)); // never inserted
        outside.freeze();
        let mut new_banks = HashMap::new();
        let (mut expected, mut accepted, mut purged) = (Vec::new(), Vec::new(), 0);
        for slot in (1..=40).filter(|slot| *slot != 4) {
            let offset = (slot % 7 == 0).then_some(slot);
            let bank = if slot % 5 == 0 {
                let orphan = child(&outside, slot);
                expected.push(ids(Discarded, &orphan, &outside));
                orphan
            } else {
                let bank = child(&bank0, slot);
                if slot <= 3 {
                    expected.push(ids(Discarded, &bank, &bank0));
                } else {
                    accepted.push((slot, bank.bank_id()));
                    purged += usize::from(offset.is_some());
                }
                bank
            };
            new_banks.insert(slot, (bank, offset));
        }
        assert_eq!(
            (new_banks.len(), expected.len(), accepted.len()),
            (39, 11, 28)
        );
        assert_eq!(purged, 4);
        let expected = sorted(expected);

        let (sender, purges) = unbounded();
        let sender = TransactionStatusSender {
            sender,
            dependency_tracker: None,
        };
        let mut progress = ProgressMap::default();
        let mut reported = Vec::new();
        feed.events();
        insert_new_banks_reporting(
            &forks,
            new_banks,
            &mut progress,
            Some(&sender),
            |candidate| {
                // Fails while this thread holds a read or a write guard.
                drop(forks.try_write().expect("no bank forks guard is held"));
                reported.push((
                    Discarded.to_wire(),
                    candidate.slot,
                    candidate.bank_id,
                    candidate.parent_slot,
                    candidate.parent_bank_id,
                ));
                assert!(solana_runtime::mev::lifecycle::publish(
                    solana_runtime::mev::lifecycle::Event::Discarded,
                    candidate,
                ));
            },
        )
        .unwrap();
        assert_eq!(sorted(reported), expected);
        assert_eq!(feed.events(), expected);

        let forks_now = forks.read().unwrap();
        for bank in &retained {
            assert_eq!(
                forks_now.get(bank.slot()).unwrap().bank_id(),
                bank.bank_id()
            );
        }
        for (slot, bank_id) in &accepted {
            assert_eq!(forks_now.get(*slot).unwrap().bank_id(), *bank_id);
        }
        assert!(
            (5..=40)
                .step_by(5)
                .all(|slot| forks_now.get(slot).is_none())
        );
        drop(forks_now);
        assert_eq!(progress.len(), purged);
        assert_eq!(purges.try_iter().count(), purged);
        feed.finish();
    });
}

/// Enables Alpenglow on the forks' migration status, as the controller
/// handler requires, advancing only the phases still pending (the forks'
/// own initialization may already have activated the feature or more).
fn enable_alpenglow(forks: &RwLock<BankForks>) {
    let migration_status = forks.read().unwrap().migration_status();
    if migration_status.is_alpenglow_enabled() {
        return;
    }
    if migration_status.is_pre_feature_activation() {
        migration_status.record_feature_activation(0);
    }
    if migration_status.is_in_migration() {
        let genesis_block = Block::new_unique(0);
        migration_status.set_genesis_block(genesis_block);
        migration_status.set_genesis_certificate(Arc::new(GenesisCert {
            block: genesis_block,
            signature: CertSignature {
                signature: BLSSignature([0; BLS_SIGNATURE_AFFINE_SIZE]),
                bitmap: vec![],
            },
        }));
    }
    if migration_status.is_ready_to_enable() {
        migration_status.enable_alpenglow_during_startup();
    }
    assert!(migration_status.is_alpenglow_enabled());
}

/// The `InsertBank` handler: an occupied slot and a parent replaced by
/// another bank at its slot are each one DISCARDED with the candidate's real
/// parent, published before the response; the retained bank gets nothing;
/// an accepted candidate gets nothing. On a held ring 3 the rejection is
/// lost and counted once, and the caller still gets its answer.
#[test]
fn insert_bank_rejections_are_discarded_once() {
    isolated("insert_bank_rejections_are_discarded_once", || {
        let mut feed = Feed::start();
        let (forks, bank0) = forks();
        enable_alpenglow(&forks);
        let ledger_path = get_tmp_ledger_path_auto_delete!();
        let blockstore = Arc::new(Blockstore::open(ledger_path.path()).unwrap());
        let (drop_bank_sender, _drop_banks) = bounded(16);
        let (votor_commitment_sender, _commitments) = bounded(16);
        let context = ProcessBankForksContext {
            bank_forks: forks.clone(),
            blockstore,
            snapshot_controller: None,
            bank_notification_sender: None,
            transaction_status_sender: None,
            rpc_subscriptions: None,
            drop_bank_sender,
            // Not consulted by the InsertBank arm; the zero-stake genesis
            // has no leader schedule to build.
            leader_schedule_cache: Arc::new(LeaderScheduleCache::default()),
            votor_commitment_sender,
        };
        let mut progress = ProgressMap::default();
        let mut freelist = Vec::new();
        let mut send = |bank: Bank, feed: &mut Feed| {
            let (response_sender, response) = bounded(1);
            ReplayStage::process_bank_forks_command(
                BankForksCommand::InsertBank {
                    bank: Box::new(bank),
                    response_sender,
                },
                &context,
                &mut progress,
                &mut freelist,
            );
            // The response is already there, and so is any event.
            let inserted = response.try_recv().unwrap().map(|bank| bank.bank_id());
            (inserted, feed.events())
        };

        let first1 = child(&bank0, 1);
        let first1_id = first1.bank_id();
        feed.events();
        assert_eq!(send(first1, &mut feed), (Some(first1_id), vec![]));
        let retained1 = forks.read().unwrap().get(1).unwrap();

        // Occupied slot: the candidate's own ids, none for the retained 1.
        let occupied = child(&bank0, 1);
        let expected = vec![ids(Discarded, &occupied, &bank0)];
        feed.events();
        assert_eq!(send(occupied, &mut feed), (None, expected));
        assert_eq!(
            forks.read().unwrap().get(1).unwrap().bank_id(),
            retained1.bank_id()
        );

        // Parent mismatch: a child of a replaced bank 1, with its real parent.
        let stale_parent = Arc::new(child(&bank0, 1));
        stale_parent.freeze();
        let orphan = child(&stale_parent, 2);
        let expected = vec![ids(Discarded, &orphan, &stale_parent)];
        feed.events();
        assert_eq!(send(orphan, &mut feed), (None, expected));
        assert!(forks.read().unwrap().get(2).is_none());

        // Contention: the rejection is lost and counted once.
        let occupied = child(&bank0, 1);
        feed.events();
        let before = feed.contention();
        let host = Arc::clone(&feed.host);
        let hold = host.hold_events_ring();
        let (inserted, _) = send(occupied, &mut feed);
        drop(hold);
        assert_eq!(inserted, None);
        assert_eq!(feed.contention(), before + 1);
        assert!(feed.events().is_empty());
        feed.finish();
    });
}

/// Hard dead: one DEAD with the real parent ids, and a dead bank cleared
/// later is discarded once by the same id. (The soft cases follow, through
/// replay's normal soft-dead decision.)
#[test]
fn hard_dead_is_reported_once() {
    isolated("hard_dead_is_reported_once", || {
        let mut feed = Feed::start();
        let (forks, bank0) = forks();
        let ledger_path = get_tmp_ledger_path_auto_delete!();
        let (replay_vote_sender, _votes) = unbounded();
        let notifications = DeadSlotNotifications {
            blockstore: Arc::new(Blockstore::open(ledger_path.path()).unwrap()),
            rpc_subscriptions: None,
            slot_status_notifier: None,
            replay_vote_sender,
        };
        let mut progress = ProgressMap::default();
        let new_progress = || ForkProgress::new(Hash::default(), None, None, 0, 0, None);

        let bank1 = insert(&forks, child(&bank0, 1));
        progress.insert(1, new_progress());
        feed.events();
        mark_hard_dead_slot_notifications(
            &bank1,
            "test".to_string(),
            DeadSlotLogLevel::Info,
            &mut progress,
            &notifications,
        );
        assert_eq!(feed.events(), vec![ids(Dead, &bank1, &bank0)]);
        assert!(matches!(
            progress.get(&1).unwrap().dead_reason,
            Some(DeadSlotReason::Hard)
        ));

        // A dead bank cleared later is discarded once, by the same id.
        forks.write().unwrap().clear_bank(1, false);
        assert_eq!(feed.events(), vec![ids(Discarded, &bank1, &bank0)]);
        feed.finish();
    });
}

/// Inserts the shreds of a slot whose `UpdateParent` marker sits at FEC set
/// `replay_fec_set_index` (as replay's own tests build it).
fn insert_update_parent_slot(
    blockstore: &Blockstore,
    slot: Slot,
    header_parent_slot: Slot,
    update_parent_slot: Slot,
    replay_fec_set_index: u32,
) {
    use {
        solana_entry::block_component::{
            BlockComponent, BlockHeaderV1, UpdateParentV1, VersionedBlockMarker,
        },
        solana_keypair::Keypair,
        solana_ledger::shred::{ProcessShredsStats, Shredder},
    };
    let shreds = |marker, index| {
        Shredder::new(slot, header_parent_slot, 0, 0)
            .unwrap()
            .make_merkle_shreds_from_component(
                &Keypair::new(),
                &BlockComponent::new_block_marker(marker),
                false,
                Hash::new_unique(),
                index,
                index,
                &mut ProcessShredsStats::default(),
            )
    };
    let mut all = shreds(
        VersionedBlockMarker::from_block_header(BlockHeaderV1 {
            parent_slot: header_parent_slot,
            parent_block_id: BlockId::new_unique(),
        }),
        0,
    );
    all.extend(shreds(
        VersionedBlockMarker::from_update_parent(UpdateParentV1 {
            new_parent_slot: update_parent_slot,
            new_parent_block_id: BlockId::new_unique(),
        }),
        replay_fec_set_index,
    ));
    blockstore.insert_shreds(all, true).unwrap();
}

/// Replay's own dead-slot context (no Tower structures, Alpenglow).
fn dead_slot_context<'a>(
    blockstore: Arc<Blockstore>,
    replay_vote_sender: solana_runtime::vote_sender_types::ReplayVoteSender,
    ancestor_hashes: &'a crate::repair::ancestor_hashes_service::AncestorHashesReplayUpdateSender,
    to_repair: &'a mut crate::repair::cluster_slot_state_verifier::DuplicateSlotsToRepair,
    purge_counter: &'a mut crate::repair::cluster_slot_state_verifier::PurgeRepairSlotCounter,
    migration_status: &'a MigrationStatus,
) -> DeadSlotContext<'a> {
    DeadSlotContext {
        notifications: DeadSlotNotifications {
            blockstore,
            rpc_subscriptions: None,
            slot_status_notifier: None,
            replay_vote_sender,
        },
        duplicate: DeadSlotDuplicateContext {
            root: 0,
            duplicate_slots_to_repair: to_repair,
            ancestor_hashes_replay_update_sender: ancestor_hashes,
            purge_repair_slot_counter: purge_counter,
            tbft_structs: None,
        },
        migration_status,
    }
}

/// Alpenglow active with block markers, as replay's own tests set it up.
fn post_migration_status() -> MigrationStatus {
    let migration_status = MigrationStatus::default();
    migration_status.record_feature_activation(0);
    let genesis_block = Block::new_unique(0);
    migration_status.set_genesis_block(genesis_block);
    migration_status.set_genesis_certificate(Arc::new(GenesisCert {
        block: genesis_block,
        signature: CertSignature {
            signature: BLSSignature([0; BLS_SIGNATURE_AFFINE_SIZE]),
            bitmap: vec![],
        },
    }));
    migration_status.enable_alpenglow_during_startup();
    migration_status
}

/// A recoverable replay failure before the `UpdateParent` marker: replay's
/// own decision (`mark_replay_dead_slot`) marks the bank soft dead and it is
/// reported DEAD once with its real parent; the soft-dead pass then restarts
/// the slot from the marker, clearing the bank (DISCARDED once, same id,
/// nothing for the retained parent); the restarted bank is a new one,
/// CREATED with its own id and inserted by `insert_new_banks` without a
/// further event.
#[test]
fn soft_dead_then_restart_is_dead_discarded_created() {
    isolated("soft_dead_then_restart_is_dead_discarded_created", || {
        let mut feed = Feed::start();
        let super::tests::ReplayBlockstoreComponents {
            blockstore,
            vote_simulator,
            ..
        } = super::tests::replay_blockstore_components(Some(trees::tr(0) / trees::tr(1)), 1, None);
        let crate::vote_simulator::VoteSimulator {
            bank_forks,
            mut progress,
            ..
        } = vote_simulator;
        let slot = 4;
        insert_update_parent_slot(&blockstore, slot, 3, 0, 32);
        let bank0 = bank_forks.read().unwrap().get(0).unwrap();
        let first = insert(&bank_forks, child(&bank0, slot));
        let fork_progress = ForkProgress::new(first.last_blockhash(), Some(0), None, 0, 0, None);
        fork_progress.replay_progress.write().unwrap().num_shreds = 5;
        progress.insert(slot, fork_progress);

        let (replay_vote_sender, _votes) = unbounded();
        let (ancestor_hashes, _updates) = unbounded();
        let mut to_repair = DuplicateSlotsToRepair::default();
        let mut purge_counter = PurgeRepairSlotCounter::default();
        let migration_status = post_migration_status();
        let mut context = dead_slot_context(
            blockstore.clone(),
            replay_vote_sender.clone(),
            &ancestor_hashes,
            &mut to_repair,
            &mut purge_counter,
            &migration_status,
        );
        feed.events();
        mark_replay_dead_slot(
            &first,
            &BlockstoreProcessorError::InvalidTransaction(
                solana_transaction_error::TransactionError::AccountNotFound,
            ),
            &mut progress,
            &mut context,
        );
        drop(context);
        assert!(matches!(
            progress.get(&slot).unwrap().dead_reason,
            Some(DeadSlotReason::ReplayFailureBeforeUpdateParent)
        ));
        assert!(!blockstore.is_dead(slot));
        assert_eq!(feed.events(), vec![ids(Dead, &first, &bank0)]);

        let (sender, purges) = unbounded();
        let sender = TransactionStatusSender {
            sender,
            dependency_tracker: None,
        };
        process_soft_dead_slots(
            &solana_pubkey::Pubkey::new_unique(),
            &blockstore,
            &bank_forks,
            &None,
            &None,
            &mut progress,
            &mut Vec::new(),
            &replay_vote_sender,
            &migration_status,
            None,
            Some(&sender),
        )
        .unwrap();
        assert!(bank_forks.read().unwrap().get(slot).is_none());
        assert!(progress.get(&slot).is_none());
        assert_eq!(purges.try_iter().count(), 1);
        assert_eq!(feed.events(), vec![ids(Discarded, &first, &bank0)]);

        // The restart: a new bank at the slot, from the marker's offset.
        let second = child(&bank0, slot);
        assert_ne!(second.bank_id(), first.bank_id());
        let created = vec![ids(Created, &second, &bank0)];
        assert_eq!(feed.events(), created);
        let second_id = second.bank_id();
        let new_banks = HashMap::from([(slot, (second, Some(32)))]);
        insert_new_banks(&bank_forks, new_banks, &mut progress, Some(&sender)).unwrap();
        assert_eq!(
            bank_forks.read().unwrap().get(slot).unwrap().bank_id(),
            second_id
        );
        assert_eq!(
            progress
                .get(&slot)
                .unwrap()
                .replay_progress
                .read()
                .unwrap()
                .num_shreds,
            32
        );
        assert!(feed.events().is_empty());
        feed.finish();
    });
}

/// A soft-dead bank promoted to hard dead by the soft-dead pass (the slot
/// completed without a marker): DEAD once, from the soft mark, with the real
/// parent; the promotion writes the slot dead and reports nothing more.
#[test]
fn soft_dead_promotion_to_hard_is_dead_once() {
    isolated("soft_dead_promotion_to_hard_is_dead_once", || {
        let mut feed = Feed::start();
        let super::tests::ReplayBlockstoreComponents {
            blockstore,
            vote_simulator,
            ..
        } = super::tests::replay_blockstore_components(Some(trees::tr(0) / trees::tr(1)), 1, None);
        let crate::vote_simulator::VoteSimulator {
            bank_forks,
            mut progress,
            ..
        } = vote_simulator;
        let slot = 1;
        let mut meta = blockstore.meta(slot).unwrap().unwrap();
        meta.replay_fec_set_index = 0;
        meta.last_index = None;
        blockstore.put_meta(slot, &meta).unwrap();
        let (bank0, bank1) = {
            let forks = bank_forks.read().unwrap();
            (forks.get(0).unwrap(), forks.get(slot).unwrap())
        };
        let fork_progress = ForkProgress::new(bank1.last_blockhash(), Some(0), None, 0, 0, None);
        fork_progress.replay_progress.write().unwrap().num_shreds = 5;
        progress.insert(slot, fork_progress);

        let (replay_vote_sender, _votes) = unbounded();
        let (ancestor_hashes, _updates) = unbounded();
        let mut to_repair = DuplicateSlotsToRepair::default();
        let mut purge_counter = PurgeRepairSlotCounter::default();
        let migration_status = post_migration_status();
        let mut context = dead_slot_context(
            blockstore.clone(),
            replay_vote_sender.clone(),
            &ancestor_hashes,
            &mut to_repair,
            &mut purge_counter,
            &migration_status,
        );
        feed.events();
        mark_replay_dead_slot(
            &bank1,
            &BlockstoreProcessorError::InvalidTransaction(
                solana_transaction_error::TransactionError::AccountNotFound,
            ),
            &mut progress,
            &mut context,
        );
        drop(context);
        assert!(matches!(
            progress.get(&slot).unwrap().dead_reason,
            Some(DeadSlotReason::ReplayFailureBeforeUpdateParent)
        ));
        assert_eq!(feed.events(), vec![ids(Dead, &bank1, &bank0)]);

        // The slot completes without a marker: the pass promotes it.
        let mut meta = blockstore.meta(slot).unwrap().unwrap();
        meta.consumed = 1;
        meta.last_index = Some(0);
        blockstore.put_meta(slot, &meta).unwrap();
        process_soft_dead_slots(
            &solana_pubkey::Pubkey::new_unique(),
            &blockstore,
            &bank_forks,
            &None,
            &None,
            &mut progress,
            &mut Vec::new(),
            &replay_vote_sender,
            &migration_status,
            None,
            None,
        )
        .unwrap();
        assert!(blockstore.is_dead(slot));
        assert!(matches!(
            progress.get(&slot).unwrap().dead_reason,
            Some(DeadSlotReason::Hard)
        ));
        assert!(
            feed.events().is_empty(),
            "the promotion reports nothing more"
        );
        feed.finish();
    });
}
