//! Early/deshred transaction publishing from `solComplDataSet` (Hook A).
//!
//! Runs on the `solComplDataSet` thread after `CompletedDataSetsService`
//! deserializes a completed data set's `Vec<Entry>`. Publishes each admitted
//! non-vote transaction's canonical bincode wire bytes as a
//! `KIND_DESHRED_WIRE_TX` record on the host's dedicated `deshred_ring_id`
//! without acquiring any bank lock or resolving address lookup tables.

use solana_entry::entry::Entry;

/// Maximum lag in slots behind `max_slots.shred_insert` for which deshred
/// transactions are still published. Older catch-up slots are skipped so a
/// replay/catch-up burst never trips `DetachReason::Budget`.
pub const DESHRED_MAX_SLOT_LAG: u64 = 4;

/// Returns `true` when `slot` is more than [`DESHRED_MAX_SLOT_LAG`] slots
/// behind `max_shred_insert_slot` and should be skipped for deshred publishing.
#[inline(always)]
pub fn is_stale_slot(slot: u64, max_shred_insert_slot: u64) -> bool {
    slot.saturating_add(DESHRED_MAX_SLOT_LAG) < max_shred_insert_slot
}

/// Fast relaxed check of whether an attached MEV session currently wants
/// deshredded transactions (`SUB_WANT_DESHRED`).
///
/// `CompletedDataSetsService` uses this to avoid reading/deserializing entries
/// from `Blockstore` when no RPC subscriber, geyser notifier, or MEV deshred
/// consumer wants them.
#[inline(always)]
pub fn deshred_wanted() -> bool {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    {
        mev_host::enabled() && mev_host::deshred_wanted()
    }
    #[cfg(not(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    )))]
    {
        false
    }
}

/// Publishes non-vote transactions from one completed data set onto the host's
/// dedicated deshred ring as `KIND_DESHRED_WIRE_TX`.
///
/// Opens at most one `Tap` for the entire completed data set (blockstore reads
/// and RPC/geyser notifications stay outside the tap), skips stale catch-up
/// slots, skips simple vote transactions, skips records exceeding the host's
/// record cap (counted in `deshred_oversize`, never truncated, no `commit_seq`
/// hole), and never blocks if the deshred ring is full.
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub fn publish_completed_data_set(
    slot: u64,
    shred_start: u32,
    shred_end_exclusive: u32,
    entries: &[Entry],
    max_shred_insert_slot: u64,
) {
    use {
        mev_api::wire::{
            DESHRED_ENTRY_FRAMED, DeshredWireTx, FeedPrefix, KIND_DESHRED_WIRE_TX,
            encode_deshred_wire_tx_direct,
        },
        mev_host::{Filter, Publish},
        solana_transaction::versioned::VersionedTransaction,
        std::cell::RefCell,
    };

    thread_local! {
        static WIRE_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4096));
    }

    if entries.is_empty() || is_stale_slot(slot, max_shred_insert_slot) || !deshred_wanted() {
        return;
    }

    fn matches_deshred_filter(filter: &Filter, tx: &VersionedTransaction) -> bool {
        if filter.deshred_all() || filter.is_empty() {
            return true;
        }
        if tx
            .message
            .static_account_keys()
            .iter()
            .any(|key| filter.matches_message_key(key.as_array()))
        {
            return true;
        }
        tx.message.address_table_lookups().is_some_and(|lookups| {
            lookups
                .iter()
                .any(|lookup| filter.matches_message_key(lookup.account_key.as_array()))
        })
    }

    mev_host::with_publisher(|publisher| {
        let Some(mut tap) = publisher.tap() else {
            return;
        };
        if !tap.filter().want_deshred() || !tap.has_deshred_ring() {
            return;
        }
        let max_body = tap.max_body();
        WIRE_BUF.with(|cell| {
            let Ok(mut buf) = cell.try_borrow_mut() else {
                return;
            };
            for entry in entries {
                for tx in &entry.transactions {
                    let Some(signature) = tx.signatures.first() else {
                        continue;
                    };
                    if crate::completed_data_sets_service::is_simple_vote_transaction(tx) {
                        continue;
                    }
                    if !matches_deshred_filter(tap.filter(), tx) {
                        tap.note_filtered();
                        continue;
                    }
                    buf.clear();
                    if bincode::serialize_into(&mut *buf, tx).is_err() {
                        continue;
                    }
                    let Ok(wire_len) = u32::try_from(buf.len()) else {
                        tap.note_deshred_oversize();
                        continue;
                    };
                    if wire_len == 0 {
                        continue;
                    }
                    let Some(padded_wire) = buf.len().checked_next_multiple_of(8) else {
                        tap.note_deshred_oversize();
                        continue;
                    };
                    let Some(body_len) = DeshredWireTx::SIZE.checked_add(padded_wire) else {
                        tap.note_deshred_oversize();
                        continue;
                    };
                    if body_len > max_body {
                        tap.note_deshred_oversize();
                        continue;
                    }
                    let outcome = tap.publish_deshred_direct(
                        KIND_DESHRED_WIRE_TX,
                        body_len,
                        |reservation, publish_ns| {
                            let fixed = DeshredWireTx {
                                prefix: FeedPrefix {
                                    publish_ns,
                                    slot,
                                    bank_id: 0,
                                    commit_seq: 0,
                                },
                                shred_start,
                                shred_end_exclusive,
                                signature: *signature.as_array(),
                                wire_len,
                                deshred_flags: DESHRED_ENTRY_FRAMED,
                            };
                            encode_deshred_wire_tx_direct(reservation, &fixed, &buf).map(|_| ())
                        },
                    );
                    if matches!(outcome, Publish::Stale | Publish::NoRing) {
                        return;
                    }
                }
            }
        });
    });
}

#[cfg(not(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
)))]
pub fn publish_completed_data_set(
    _slot: u64,
    _shred_start: u32,
    _shred_end_exclusive: u32,
    _entries: &[Entry],
    _max_shred_insert_slot: u64,
) {
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    #[test]
    fn stale_slot_threshold_allows_up_to_four_slots_of_lag() {
        assert!(!is_stale_slot(100, 100));
        assert!(!is_stale_slot(100, 104));
        assert!(is_stale_slot(100, 105));
        assert!(!is_stale_slot(0, 4));
        assert!(is_stale_slot(0, 5));
        assert!(!is_stale_slot(u64::MAX, u64::MAX));
    }

    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    mod linux_tests {
        use {
            super::*,
            crate::{
                completed_data_sets_service::CompletedDataSetsService,
                mev::{e2e_tests::isolated_at, test_fixture as common},
            },
            crossbeam_channel::bounded,
            mev_api::{
                layout::{FIRST_POOL_RING, RING_EVENTS},
                wire::{
                    DESHRED_ENTRY_FRAMED, FeedRecord, KIND_DESHRED_WIRE_TX,
                    KIND_SUBSCRIPTION_ACTIVE, SUB_DESHRED_ALL, SUB_WANT_DESHRED,
                },
            },
            solana_entry::entry::next_versioned_entry,
            solana_genesis_config::GenesisConfig,
            solana_hash::Hash,
            solana_instruction::{AccountMeta, Instruction},
            solana_keypair::Keypair,
            solana_ledger::{
                blockstore::{Blockstore, CompletedDataSetInfo},
                get_tmp_ledger_path_auto_delete,
                shred::{ProcessShredsStats, Shredder},
            },
            solana_message::{AddressLookupTableAccount, Message, VersionedMessage, v0},
            solana_pubkey::Pubkey,
            solana_rpc::max_slots::MaxSlots,
            solana_runtime::{bank::Bank, bank_forks::BankForks},
            solana_signer::Signer,
            solana_transaction::versioned::VersionedTransaction,
            std::sync::{Arc, atomic::Ordering},
        };

        fn legacy_tx(program: Pubkey, account: Pubkey, data: Vec<u8>) -> VersionedTransaction {
            let payer = Keypair::new();
            let ix = Instruction::new_with_bytes(
                program,
                &data,
                vec![AccountMeta::new_readonly(account, false)],
            );
            VersionedTransaction::try_new(
                VersionedMessage::Legacy(Message::new(&[ix], Some(&payer.pubkey()))),
                &[&payer],
            )
            .unwrap()
        }

        fn v0_alt_tx(
            program: Pubkey,
            alt_key: Pubkey,
            alt_account: Pubkey,
            data: Vec<u8>,
        ) -> VersionedTransaction {
            let payer = Keypair::new();
            let ix = Instruction::new_with_bytes(
                program,
                &data,
                vec![AccountMeta::new_readonly(alt_account, false)],
            );
            let alt = AddressLookupTableAccount {
                key: alt_key,
                addresses: vec![alt_account],
            };
            let msg =
                v0::Message::try_compile(&payer.pubkey(), &[ix], &[alt], Hash::default()).unwrap();
            VersionedTransaction::try_new(VersionedMessage::V0(msg), &[&payer]).unwrap()
        }

        fn simple_vote_tx() -> VersionedTransaction {
            let voter = Keypair::new();
            let ix = Instruction::new_with_bytes(solana_sdk_ids::vote::ID, &[], Vec::new());
            VersionedTransaction::try_new(
                VersionedMessage::Legacy(Message::new(&[ix], Some(&voter.pubkey()))),
                &[&voter],
            )
            .unwrap()
        }

        fn drain_deshred(ring: &mut mev_api::shm::RunnerRing) -> Vec<Vec<u8>> {
            common::drain(ring)
                .into_iter()
                .filter_map(|item| match item {
                    common::Item::Record {
                        kind: KIND_DESHRED_WIRE_TX,
                        payload,
                        ..
                    } => Some(payload),
                    _ => None,
                })
                .collect()
        }

        #[test]
        fn deshred_publish_filtering_stale_oversize_and_zero_cost_gate() {
            isolated_at(
                "mev::deshred::tests::linux_tests::deshred_publish_filtering_stale_oversize_and_zero_cost_gate",
                || {
                    let dir = common::TestDir::new();
                    let mut cfg = common::config(&dir);
                    cfg.reserve_deshred_ring = true;
                    cfg.limits.max_record_bytes = 512;
                    let host = common::start(cfg);
                    mev_host::install(&host);
                    let mut runner = common::attach_global(&host, &dir.socket());
                    assert_eq!(runner.deshred_ring_id, FIRST_POOL_RING);
                    let mut events = runner.ring(RING_EVENTS);
                    let mut deshred_ring = runner.ring(runner.deshred_ring_id);
                    let mut pool_ring = runner.ring(FIRST_POOL_RING + 1);

                    // Build legacy, V0/ALT, simple vote, and oversize txs.
                    let watched_prog = Pubkey::new_unique();
                    let other_prog = Pubkey::new_unique();
                    let watched_alt_table = Pubkey::new_unique();
                    let alt_hidden_account = Pubkey::new_unique();
                    let tx_legacy_match = legacy_tx(watched_prog, Pubkey::new_unique(), vec![1, 2]);
                    let tx_legacy_miss = legacy_tx(other_prog, Pubkey::new_unique(), vec![3, 4]);
                    let tx_v0_alt_table_match =
                        v0_alt_tx(other_prog, watched_alt_table, alt_hidden_account, vec![5]);
                    let tx_v0_alt_hidden = v0_alt_tx(
                        other_prog,
                        Pubkey::new_unique(),
                        alt_hidden_account,
                        vec![6],
                    );
                    let tx_vote = simple_vote_tx();
                    let tx_oversize =
                        legacy_tx(watched_prog, Pubkey::new_unique(), vec![0xAA; 600]);

                    let entries = vec![next_versioned_entry(
                        &Hash::default(),
                        1,
                        vec![
                            tx_legacy_match.clone(),
                            tx_legacy_miss.clone(),
                            tx_v0_alt_table_match.clone(),
                            tx_v0_alt_hidden.clone(),
                            tx_vote.clone(),
                            tx_oversize.clone(),
                        ],
                    )];

                    // 1. WANT_DESHRED=0 -> zero records, zero blockstore reads.
                    runner.subscribe_with(1, 0, u32::MAX, &[], &[]);
                    common::wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
                    assert!(!deshred_wanted());
                    publish_completed_data_set(50, 0, 4, &entries, 50);
                    assert!(drain_deshred(&mut deshred_ring).is_empty());

                    // Even through CompletedDataSetsService::recv_completed_data_sets with no
                    // RPC/geyser subscribers and an uninserted slot range, WANT_DESHRED=0 drains
                    // and updates max_slots.shred_insert without reading blockstore.
                    let ledger_path = get_tmp_ledger_path_auto_delete!();
                    let blockstore = Arc::new(Blockstore::open(ledger_path.path()).unwrap());
                    let max_slots = Arc::new(MaxSlots::default());
                    let bank_forks =
                        BankForks::new_rw_arc(Bank::new_for_tests(&GenesisConfig::default()));
                    let (tx_cds, rx_cds) = bounded(8);
                    tx_cds
                        .send(vec![CompletedDataSetInfo {
                            slot: 77,
                            indices: 0..2,
                        }])
                        .unwrap();
                    CompletedDataSetsService::recv_completed_data_sets(
                        &rx_cds,
                        &blockstore,
                        None,
                        &None,
                        &max_slots,
                        &bank_forks,
                    )
                    .unwrap();
                    assert_eq!(max_slots.shred_insert.load(Ordering::Relaxed), 77);
                    assert!(drain_deshred(&mut deshred_ring).is_empty());

                    // 2. SUB_WANT_DESHRED without SUB_DESHRED_ALL, keyed filter matching
                    //    `watched_prog` and `watched_alt_table`: admits static match + ALT table
                    //    key match, skips vote, skips non-matching, skips oversize (counted).
                    runner.subscribe_with(
                        2,
                        SUB_WANT_DESHRED,
                        u32::MAX,
                        &[],
                        &[watched_prog.to_bytes(), watched_alt_table.to_bytes()],
                    );
                    common::wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
                    assert!(deshred_wanted());

                    let oversize_before = host.status().totals.deshred_oversize;
                    let commit_seq_before = host.status().commit_seq;
                    publish_completed_data_set(100, 10, 14, &entries, 100);
                    let got = drain_deshred(&mut deshred_ring);
                    assert_eq!(got.len(), 2, "expected static match + ALT table match");
                    assert_eq!(
                        host.status().totals.deshred_oversize,
                        oversize_before + 1,
                        "oversize tx counted without truncation"
                    );
                    assert_eq!(
                        host.status().commit_seq,
                        commit_seq_before,
                        "deshred publish never consumes commit_seq"
                    );
                    assert!(common::drain(&mut pool_ring).is_empty());

                    let decoded: Vec<VersionedTransaction> = got
                        .iter()
                        .map(|payload| {
                            let FeedRecord::DeshredWireTx(view) =
                                FeedRecord::parse_exact(KIND_DESHRED_WIRE_TX, payload).unwrap()
                            else {
                                panic!("expected DeshredWireTx");
                            };
                            assert_eq!(view.fixed.prefix.slot, 100);
                            assert_eq!(view.fixed.prefix.bank_id, 0);
                            assert_eq!(view.fixed.prefix.commit_seq, 0);
                            assert_eq!(view.fixed.shred_start, 10);
                            assert_eq!(view.fixed.shred_end_exclusive, 14);
                            assert_eq!(view.fixed.deshred_flags, DESHRED_ENTRY_FRAMED);
                            assert!(view.fixed.entry_framed());
                            let tx: VersionedTransaction =
                                bincode::deserialize(view.wire()).unwrap();
                            assert_eq!(view.fixed.signature, *tx.signatures[0].as_array());
                            tx
                        })
                        .collect();
                    assert_eq!(
                        decoded,
                        vec![tx_legacy_match.clone(), tx_v0_alt_table_match.clone()]
                    );

                    // 3. Stale catch-up slot (slot + 4 < max_shred_insert_slot) is skipped.
                    publish_completed_data_set(95, 0, 2, &entries, 100);
                    assert!(drain_deshred(&mut deshred_ring).is_empty());

                    // 4. SUB_WANT_DESHRED | SUB_DESHRED_ALL delivers ALL non-votes even with a
                    //    non-matching key filter (so ALT-hidden programs are never missed).
                    runner.subscribe_with(
                        3,
                        SUB_WANT_DESHRED | SUB_DESHRED_ALL,
                        u32::MAX,
                        &[],
                        &[Pubkey::new_unique().to_bytes()],
                    );
                    common::wait_record(&mut events, KIND_SUBSCRIPTION_ACTIVE);
                    publish_completed_data_set(101, 20, 24, &entries, 101);
                    let got_all = drain_deshred(&mut deshred_ring);
                    assert_eq!(
                        got_all.len(),
                        4,
                        "all 4 non-vote, non-oversize txs admitted under SUB_DESHRED_ALL"
                    );

                    // 5. Real Blockstore + Shredder + CompletedDataSetsService::recv_completed_data_sets.
                    let slot = 120u64;
                    let entry = next_versioned_entry(
                        &Hash::default(),
                        1,
                        vec![tx_legacy_match.clone(), tx_v0_alt_hidden.clone(), tx_vote],
                    );
                    let shredder = Shredder::new(slot, slot - 1, 0, 0).unwrap();
                    let (data_shreds, _) = shredder.entries_to_merkle_shreds_for_tests(
                        &Keypair::new(),
                        &[entry],
                        true,
                        Hash::default(),
                        0,
                        0,
                        &mut ProcessShredsStats::default(),
                    );
                    let shred_end = data_shreds.len() as u32;
                    blockstore.insert_shreds(data_shreds, false).unwrap();
                    tx_cds
                        .send(vec![CompletedDataSetInfo {
                            slot,
                            indices: 0..shred_end,
                        }])
                        .unwrap();
                    CompletedDataSetsService::recv_completed_data_sets(
                        &rx_cds,
                        &blockstore,
                        None,
                        &None,
                        &max_slots,
                        &bank_forks,
                    )
                    .unwrap();
                    assert_eq!(max_slots.shred_insert.load(Ordering::Relaxed), slot);
                    let from_cds = drain_deshred(&mut deshred_ring);
                    assert_eq!(
                        from_cds.len(),
                        2,
                        "legacy + V0/ALT via CompletedDataSetsService"
                    );

                    // 6. Pool rings were never claimed by solComplDataSet.
                    assert_eq!(host.status().pool_rings_claimed, 0);
                    assert_eq!(host.status().totals.dropped_no_ring, 0);

                    mev_host::uninstall();
                    host.shutdown();
                },
            );
        }
    }
}
