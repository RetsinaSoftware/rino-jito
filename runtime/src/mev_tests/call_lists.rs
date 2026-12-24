//! The commit-call cap keeps the list of writes (design 35): in a call
//! whose list records (each match's record with its body and every write
//! entry, without account data) fit `max_commit_call_bytes` together, the
//! cap takes only account data, and no record of the call is
//! `WRITES_TRUNCATED` or `BODY_OMITTED` for it. A call whose lists do not
//! fit keeps one floor record for each later match, as before. Either way
//! a call publishes at most `max(cap, 160 × matches)` bytes.
//!
//! Real bank commits, on the validator's host (the windowed route, and its
//! staged loop beyond the one-pass plan) and on the stock host (the staged
//! loop). [`publish`] checks every call's bytes against that limit.

use {
    super::*,
    mev_api::wire::{TX_BODY_OMITTED, TX_WRITES_TRUNCATED},
    solana_instruction::{AccountMeta, Instruction},
    solana_message::{VersionedMessage, v1},
    solana_program_runtime::{
        declare_process_instruction, solana_sbpf::program::BuiltinFunctionDefinition,
    },
    solana_transaction::versioned::VersionedTransaction,
};

/// The default `max_commit_call_bytes`.
const CAP: u64 = 1 << 20;

/// A plain transfer's whole record in the ring: 144 + 2 × 88 + 176, and
/// the header. Also its list record: it copies no data.
const PLAIN: u64 = 512;

/// One published record.
#[derive(Clone, Copy, Debug)]
struct Row {
    /// Ring bytes: what the call is charged.
    bytes: u64,
    writes_truncated: bool,
    body_omitted: bool,
    /// Entries listed.
    writes: u16,
    /// Entries with `DATA_TRUNCATED`.
    data_cut: usize,
}

impl Row {
    /// The list of writes and the body are whole.
    fn has_its_list(&self) -> bool {
        !self.writes_truncated && !self.body_omitted
    }
}

/// One commit call's records, in order, and its counters.
struct Call {
    rows: Vec<Row>,
    /// Bytes charged to the call's cap.
    bytes: u64,
    /// Records with any truncation or omission flag.
    truncated: u64,
    floors: u64,
}

impl Call {
    fn assert_every_list(&self, what: &str) {
        for (index, row) in self.rows.iter().enumerate() {
            assert!(row.has_its_list(), "{what}: record {index}: {row:?}");
        }
        assert_eq!(self.floors, 0, "{what}");
    }
}

/// The product limits (65,536 per account, 262,144 per record, 1 MiB per
/// call) and 16 MiB rings, with the call cap `cap`.
fn product(cap: u64) -> impl FnOnce(&mut mev_host::HostConfig) {
    move |config| {
        config.limits = mev_api::layout::Limits::default();
        config.limits.max_commit_call_bytes = u32::try_from(cap).unwrap();
        config.layout.feed_ring_bytes = 16 << 20;
    }
}

/// A feed on the host of `mode`, subscribed to the owner program `owner`.
fn feed_on(mode: HostMode, adjust: impl FnOnce(&mut mev_host::HostConfig), owner: &Pubkey) -> Feed {
    let feed = Feed::start_in(mode, adjust, 0, u32::MAX, &[*owner], &[]);
    let windowed = mev_host::with_publisher(|publisher| publisher.has_service_windows());
    eprintln!("{mode:?}: service windows {windowed:?}");
    feed
}

/// Commits `txs` in one real call under the call cap `cap`; every one must
/// succeed and match. Checks that nothing was lost, that the sequence
/// numbers are consecutive, that the call is charged its records' ring
/// bytes and that these do not pass `max(cap, 160 × matches)`.
fn publish(feed: &mut Feed, bank: &Bank, txs: Vec<VersionedTransaction>, cap: u64) -> Call {
    let count = txs.len();
    let before = feed.host.status().totals;
    let batch = bank.prepare_entry_batch(txs).unwrap();
    let (results, _) = bank
        .load_execute_and_commit_transactions_with_pre_commit_callback_and_indexes(
            &batch,
            ExecutionRecordingConfig::new_single_setting(false),
            &mut ExecuteTimings::default(),
            None,
            |_| Ok(()),
            TransactionIndexes::CommittedFrom(0),
        )
        .unwrap();
    assert_eq!(results.len(), count);
    for (index, result) in results.iter().enumerate() {
        assert_eq!(
            result.as_ref().unwrap().status,
            Ok(()),
            "transaction {index}"
        );
    }
    drop(batch);
    let payloads = feed.commits(count);
    let after = feed.host.status().totals;
    assert_eq!(after.published - before.published, count as u64);
    assert_eq!(after.filtered, before.filtered);
    assert_eq!(after.dropped_ring_full, before.dropped_ring_full);
    assert_eq!(after.dropped_no_ring, before.dropped_no_ring);
    assert_eq!(after.stale, before.stale);
    let mut seq = None;
    let rows = payloads
        .iter()
        .map(|payload| {
            let record = tx_commit(payload);
            let this = record.fixed.prefix.commit_seq;
            assert_eq!(this, seq.map_or(this, |seq: u64| seq + 1));
            seq = Some(this);
            let flags = record.fixed.tx_flags;
            Row {
                bytes: ring_bytes(payload),
                writes_truncated: flags & TX_WRITES_TRUNCATED != 0,
                body_omitted: flags & TX_BODY_OMITTED != 0,
                writes: record.fixed.num_writes,
                data_cut: record
                    .writes()
                    .filter(|write| write.fixed.data_truncated())
                    .count(),
            }
        })
        .collect::<Vec<_>>();
    let bytes = after.call_bytes - before.call_bytes;
    assert_eq!(bytes, rows.iter().map(|row| row.bytes).sum::<u64>());
    assert!(
        bytes <= cap.max(160 * count as u64),
        "{bytes} bytes in a call of {count} under {cap}"
    );
    assert!(feed.host.is_active());
    Call {
        rows,
        bytes,
        truncated: after.truncated - before.truncated,
        floors: after.floor_summaries - before.floor_summaries,
    }
}

/// A transfer from a fresh payer into a fresh account of `len` data bytes
/// owned by `owner`: two entries and a 176-byte body.
fn transfer_into(bank: &Bank, owner: &Pubkey, len: usize) -> VersionedTransaction {
    let payer = funded(bank, 100 * LAMPORTS_PER_SOL);
    let to = Pubkey::new_unique();
    bank.store_account(
        &to,
        &AccountSharedData::new(10 * LAMPORTS_PER_SOL, len, owner),
    );
    system_transaction::transfer(&payer, &to, LAMPORTS_PER_SOL, bank.last_blockhash()).into()
}

/// One call of [`transfer_into`] for each of `lens`.
fn transfers(feed: &mut Feed, bank: &Bank, owner: &Pubkey, lens: &[usize], cap: u64) -> Call {
    let txs = lens
        .iter()
        .map(|len| transfer_into(bank, owner, *len))
        .collect();
    publish(feed, bank, txs, cap)
}

/// Performance's cap test at the product defaults (task_f8b9ab55df10,
/// `part1/cap-test.patch`): 17 transfers in one call, 15 that copy 65,536
/// bytes each, a 16th sized so that `left` bytes of the call would remain,
/// and a plain transfer. Before the lists were kept, the plain transfer
/// had `BODY_OMITTED` with 496 or 336 bytes left and `WRITES_TRUNCATED`
/// with 320, 176 or 160. Now the 16th gives up data instead, and the last
/// record is whole whatever is left.
fn a_full_call_keeps_the_last_list(mode: HostMode) {
    let genesis = create_genesis_config(100_000 * LAMPORTS_PER_SOL);
    let bank = Bank::new_for_tests(&genesis.genesis_config);
    let owner = Pubkey::new_unique();
    let mut feed = feed_on(mode, product(CAP), &owner);
    // One full record and one plain transfer, each alone in its call.
    let big = transfers(&mut feed, &bank, &owner, &[65_536], CAP).rows[0].bytes;
    let plain = transfers(&mut feed, &bank, &owner, &[0], CAP).rows[0];
    assert_eq!((big, plain.bytes, plain.writes), (66_048, PLAIN, 2));
    // Over `max_account_bytes`: cut by that limit, not by the call.
    let over = transfers(&mut feed, &bank, &owner, &[65_544], CAP);
    assert_eq!((over.rows[0].bytes, over.rows[0].data_cut), (big, 1));
    for left in [PLAIN, PLAIN - 16, 336, 320, 176, 160] {
        let sixteenth = CAP - left - 15 * big;
        let mut lens = vec![65_536; 15];
        lens.push(65_536 - usize::try_from(big - sixteenth).unwrap());
        lens.push(0);
        let call = transfers(&mut feed, &bank, &owner, &lens, CAP);
        let last = call.rows[16];
        eprintln!(
            "left={left} call_bytes={} truncated={} floors={} sixteenth={:?} last={last:?}",
            call.bytes, call.truncated, call.floors, call.rows[15]
        );
        assert!(
            last.has_its_list(),
            "{left} bytes left: the last record lost its list: {last:?}"
        );
        assert_eq!(
            (last.bytes, last.writes, last.data_cut),
            (PLAIN, 2, 0),
            "{left}"
        );
        call.assert_every_list(&format!("{left} bytes left"));
        for row in &call.rows[..15] {
            assert_eq!((row.bytes, row.data_cut), (big, 0), "{left}");
        }
        // The 16th has what the call leaves after the last one's list.
        let room = CAP - 15 * big - PLAIN;
        let cut = sixteenth > room;
        assert_eq!(call.rows[15].bytes, sixteenth.min(room), "{left}");
        assert_eq!(call.rows[15].data_cut, usize::from(cut), "{left}");
        assert_eq!(call.truncated, u64::from(cut), "{left}");
        assert_eq!(
            call.bytes,
            if cut { CAP } else { CAP - left + PLAIN },
            "{left}"
        );
    }
    feed.finish();
}

/// The first regression test of the list reserve: it fails on the code before the fix
/// (`BODY_OMITTED` on the last record with 496 bytes left).
#[test]
fn a_full_call_keeps_the_last_list_on_the_validator_route() {
    isolated(
        "call_lists::a_full_call_keeps_the_last_list_on_the_validator_route",
        || a_full_call_keeps_the_last_list(HostMode::Validator),
    );
}

#[test]
fn a_full_call_keeps_the_last_list_on_the_stock_route() {
    isolated(
        "call_lists::a_full_call_keeps_the_last_list_on_the_stock_route",
        || a_full_call_keeps_the_last_list(HostMode::Stock),
    );
}

/// The other cases of Performance's cap test, where a full banking batch
/// wants more than the call's cap. Before, the records after the cap was
/// used up were floors (`WRITES_TRUNCATED`): the 17th of 17 full records,
/// 48 of 64, the last of 64 that copy 16,384 bytes each. Now every record
/// has its list and the call is exactly its cap.
fn full_batches_give_up_only_data(mode: HostMode) {
    let genesis = create_genesis_config(100_000 * LAMPORTS_PER_SOL);
    let bank = Bank::new_for_tests(&genesis.genesis_config);
    let owner = Pubkey::new_unique();
    let mut feed = feed_on(mode, product(CAP), &owner);
    let big = 66_048;

    // 17 full records: 15 whole, the 16th with what is left before the
    // 17th's list, the 17th with no data.
    let call = transfers(&mut feed, &bank, &owner, &[65_536; 17], CAP);
    call.assert_every_list("17 full");
    for row in &call.rows[..15] {
        assert_eq!((row.bytes, row.data_cut), (big, 0));
    }
    assert_eq!(call.rows[15].bytes, CAP - 15 * big - PLAIN);
    assert_eq!(call.rows[15].data_cut, 1);
    assert_eq!((call.rows[16].bytes, call.rows[16].data_cut), (PLAIN, 1));
    assert_eq!((call.bytes, call.truncated), (CAP, 2));

    // 64 full records, a full banking batch: the first take the data, the
    // rest their lists.
    let call = transfers(&mut feed, &bank, &owner, &[65_536; 64], CAP);
    call.assert_every_list("64 full");
    let whole = call.rows.iter().filter(|row| row.data_cut == 0).count();
    assert_eq!(
        whole,
        usize::try_from((CAP - 64 * PLAIN) / (big - PLAIN)).unwrap()
    );
    for (index, row) in call.rows.iter().enumerate() {
        assert_eq!(row.data_cut, usize::from(index >= whole), "{index}");
        assert_eq!(row.writes, 2, "{index}");
        if index > whole {
            assert_eq!(row.bytes, PLAIN, "{index}");
        }
    }
    assert_eq!((call.bytes, call.truncated), (CAP, (64 - whole) as u64));

    // 64 records of 16,384 bytes are the cap exactly: nothing is cut.
    let call = transfers(&mut feed, &bank, &owner, &[15_872; 64], CAP);
    call.assert_every_list("64 x 15,872");
    assert_eq!((call.bytes, call.truncated), (CAP, 0));
    assert!(call.rows.iter().all(|row| row.bytes == 16_384));

    // A little more each: the last record, or the last two, give up data
    // only (at 16,384 the last two have exactly their lists left).
    for (len, cut) in [(16_000, 1), (16_384, 2)] {
        let call = transfers(&mut feed, &bank, &owner, &[len; 64], CAP);
        call.assert_every_list(&format!("64 x {len}"));
        assert_eq!((call.bytes, call.truncated), (CAP, cut as u64), "{len}");
        for (index, row) in call.rows.iter().enumerate() {
            assert_eq!(row.data_cut, usize::from(index >= 64 - cut), "{len}");
        }
    }
    feed.finish();
}

#[test]
fn full_batches_give_up_only_data_on_the_validator_route() {
    isolated(
        "call_lists::full_batches_give_up_only_data_on_the_validator_route",
        || full_batches_give_up_only_data(HostMode::Validator),
    );
}

#[test]
fn full_batches_give_up_only_data_on_the_stock_route() {
    isolated(
        "call_lists::full_batches_give_up_only_data_on_the_stock_route",
        || full_batches_give_up_only_data(HostMode::Stock),
    );
}

declare_process_instruction!(TouchEveryAccount, 1, |invoke_context| {
    // Changes the first data byte of every instruction account, so that
    // each one is stored.
    let transaction_context = &invoke_context.transaction_context;
    let instruction_context = transaction_context.get_current_instruction_context()?;
    for index in 0..instruction_context.get_number_of_instruction_accounts() {
        let mut account = instruction_context.try_borrow_instruction_account(index)?;
        if let Some(first) = account.get_data_mut()?.first_mut() {
            *first = first.wrapping_add(1);
        }
    }
    Ok(())
});

/// Account locks of a V1 transaction once `increase_tx_v1_account_lock_limit`
/// is active: the largest limit there is.
const V1_LOCKS: usize = 96;

/// The worst legal batch: 64 V1 transactions in one call, each with 96
/// account locks (payer, program and 94 accounts of the subscribed owner
/// program, which one instruction changes) and so 95 stored accounts, 94 of
/// them with 1,024 bytes to copy. Each is a legal transaction of 3.3 KB.
/// Their list records alone are 0.58 MiB; whole they want 6.5 MiB. Every
/// record keeps its 95 entries and its body, and the call stays within
/// its cap.
fn the_worst_legal_batch_keeps_every_list(mode: HostMode) {
    let genesis = create_genesis_config(100_000 * LAMPORTS_PER_SOL);
    let mut bank = Bank::new_for_tests(&genesis.genesis_config);
    bank.activate_feature(&agave_feature_set::enable_tx_v1::id());
    bank.activate_feature(&agave_feature_set::increase_tx_v1_account_lock_limit::id());
    // The subscribed owner program: it owns the accounts and changes them.
    let owner = Pubkey::new_unique();
    bank.add_mockup_builtin(owner, TouchEveryAccount::register);
    let (bank, _forks) = bank.wrap_with_bank_forks_for_tests();
    assert_eq!(bank.get_transaction_account_lock_limits().v1, V1_LOCKS);
    let mut feed = feed_on(mode, product(CAP), &owner);
    let blockhash = bank.last_blockhash();
    let targets = V1_LOCKS - 2;
    let one = |bank: &Bank| {
        let payer = funded(bank, 100 * LAMPORTS_PER_SOL);
        let accounts = (0..targets)
            .map(|_| {
                let key = Pubkey::new_unique();
                bank.store_account(
                    &key,
                    &AccountSharedData::new(10 * LAMPORTS_PER_SOL, 1_024, &owner),
                );
                AccountMeta::new(key, false)
            })
            .collect();
        let message = v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[Instruction::new_with_bytes(owner, &[], accounts)],
            blockhash,
            v1::TransactionConfig {
                priority_fee: None,
                compute_unit_limit: Some(200_000),
                loaded_accounts_data_size_limit: Some(64 * 1024 * 1024),
                heap_size: None,
            },
        )
        .unwrap();
        assert_eq!(message.account_keys.len(), V1_LOCKS);
        VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap()
    };
    // Alone in its call, one is whole.
    let alone = publish(&mut feed, &bank, vec![one(&bank)], CAP);
    let whole = alone.rows[0];
    assert_eq!(
        (whole.writes, whole.data_cut, alone.truncated),
        (targets as u16 + 1, 0, 0)
    );
    assert!(whole.has_its_list());
    // The list record: the whole one without its data.
    let list = whole.bytes - targets as u64 * 1_024;
    eprintln!("{V1_LOCKS} locks: record {} list {list}", whole.bytes);
    assert!(list > 160 + 95 * 88 && list <= 16_384);
    assert!(64 * list <= CAP && 64 * whole.bytes > 6 * CAP);

    let call = publish(&mut feed, &bank, (0..64).map(|_| one(&bank)).collect(), CAP);
    call.assert_every_list("64 x 96 locks");
    assert!(
        call.rows
            .iter()
            .all(|row| row.writes == targets as u16 + 1 && row.bytes >= list)
    );
    assert!(call.truncated > 0, "the cap took data");
    // The cap is used up to one record's rounding.
    assert!(call.bytes > CAP - 16 && call.bytes <= CAP, "{}", call.bytes);
    feed.finish();
}

#[test]
fn the_worst_legal_batch_keeps_every_list_on_the_validator_route() {
    isolated(
        "call_lists::the_worst_legal_batch_keeps_every_list_on_the_validator_route",
        || the_worst_legal_batch_keeps_every_list(HostMode::Validator),
    );
}

#[test]
fn the_worst_legal_batch_keeps_every_list_on_the_stock_route() {
    isolated(
        "call_lists::the_worst_legal_batch_keeps_every_list_on_the_stock_route",
        || the_worst_legal_batch_keeps_every_list(HostMode::Stock),
    );
}

/// More matches than the constant bound covers at this cap (65 or more at
/// the default), so the lists are summed before the first record: 100
/// transfers whose lists fit. Every record has its list; data is cut.
fn a_batch_over_the_bound_keeps_every_list(mode: HostMode) {
    let genesis = create_genesis_config(100_000 * LAMPORTS_PER_SOL);
    let bank = Bank::new_for_tests(&genesis.genesis_config);
    let owner = Pubkey::new_unique();
    let mut feed = feed_on(mode, product(CAP), &owner);
    let call = transfers(&mut feed, &bank, &owner, &[16_384; 100], CAP);
    call.assert_every_list("100 x 16,384");
    let whole = call.rows.iter().filter(|row| row.data_cut == 0).count();
    assert_eq!(
        whole,
        usize::try_from((CAP - 100 * PLAIN) / 16_384).unwrap()
    );
    assert_eq!((call.bytes, call.truncated), (CAP, (100 - whole) as u64));
    // And a batch that fits whole is untouched.
    let call = transfers(&mut feed, &bank, &owner, &[1_024; 100], CAP);
    call.assert_every_list("100 x 1,024");
    assert_eq!((call.bytes, call.truncated), (100 * (PLAIN + 1_024), 0));
    feed.finish();
}

#[test]
fn a_batch_over_the_bound_keeps_every_list_on_the_validator_route() {
    isolated(
        "call_lists::a_batch_over_the_bound_keeps_every_list_on_the_validator_route",
        || a_batch_over_the_bound_keeps_every_list(HostMode::Validator),
    );
}

#[test]
fn a_batch_over_the_bound_keeps_every_list_on_the_stock_route() {
    isolated(
        "call_lists::a_batch_over_the_bound_keeps_every_list_on_the_stock_route",
        || a_batch_over_the_bound_keeps_every_list(HostMode::Stock),
    );
}

/// Beyond the one-pass plan (more than 256 transactions) the validator's
/// route is the staged loop on the windowed tap: 300 transfers whose lists
/// fit keep them there too.
#[test]
fn a_call_beyond_the_plan_keeps_every_list() {
    isolated(
        "call_lists::a_call_beyond_the_plan_keeps_every_list",
        || {
            let genesis = create_genesis_config(100_000 * LAMPORTS_PER_SOL);
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let owner = Pubkey::new_unique();
            let mut feed = feed_on(HostMode::Validator, product(CAP), &owner);
            const { assert!(300 > crate::mev::tx_bench::MAX_PLANNED) };
            let call = transfers(&mut feed, &bank, &owner, &[8_192; 300], CAP);
            call.assert_every_list("300 x 8,192");
            let whole = call.rows.iter().filter(|row| row.data_cut == 0).count();
            assert_eq!(whole, usize::try_from((CAP - 300 * PLAIN) / 8_192).unwrap());
            assert_eq!((call.bytes, call.truncated), (CAP, (300 - whole) as u64));
            feed.finish();
        },
    );
}

/// What the floor reserve (the rule before the lists were kept, and still
/// the rule of a call whose lists do not fit) gives `matches` plain
/// transfers under `cap`: `(ring bytes, WRITES_TRUNCATED, BODY_OMITTED,
/// entries)` of each. A record may have what is left after 160 bytes for
/// each later match, in whole 16-byte units; at 160 or less it is the
/// floor.
fn floors_rule(cap: u64, matches: u64) -> Vec<(u64, bool, bool, u16)> {
    let mut left = cap;
    (0..matches)
        .map(|index| {
            let room = left.saturating_sub(160 * (matches - 1 - index)) & !15;
            let row = if room >= PLAIN {
                (PLAIN, false, false, 2)
            } else if room >= 336 {
                (336, false, true, 2)
            } else if room >= 256 {
                (256, true, true, 1)
            } else {
                (160, true, true, 0)
            };
            left = left.saturating_sub(row.0);
            row
        })
        .collect()
}

/// Calls whose lists do not fit the cap keep the floor reserve, record for
/// record: 64 plain transfers (32,768 bytes of lists) under caps from one
/// floor each to one byte short of the lists. With the lists' 32,768
/// bytes every record is whole.
fn lists_that_do_not_fit_keep_the_floor_reserve(mode: HostMode) {
    for cap in [10_240, 10_256, 16_384, 20_000, 32_767, 32_768] {
        let genesis = create_genesis_config(100_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let owner = Pubkey::new_unique();
        let mut feed = feed_on(mode, product(cap), &owner);
        let call = transfers(&mut feed, &bank, &owner, &[0; 64], cap);
        let got = call
            .rows
            .iter()
            .map(|row| {
                (
                    row.bytes,
                    row.writes_truncated,
                    row.body_omitted,
                    row.writes,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(got, floors_rule(cap, 64), "cap {cap}");
        let cut = got.iter().filter(|row| row.1 || row.2).count();
        eprintln!("cap {cap}: {} bytes, {cut} records cut", call.bytes);
        assert_eq!(cut == 0, cap >= 64 * PLAIN, "cap {cap}");
        feed.finish();
    }
}

#[test]
fn lists_that_do_not_fit_keep_the_floor_reserve_on_the_validator_route() {
    isolated(
        "call_lists::lists_that_do_not_fit_keep_the_floor_reserve_on_the_validator_route",
        || lists_that_do_not_fit_keep_the_floor_reserve(HostMode::Validator),
    );
}

#[test]
fn lists_that_do_not_fit_keep_the_floor_reserve_on_the_stock_route() {
    isolated(
        "call_lists::lists_that_do_not_fit_keep_the_floor_reserve_on_the_stock_route",
        || lists_that_do_not_fit_keep_the_floor_reserve(HostMode::Stock),
    );
}

/// Call caps of 0 and 160: every match of a call gets the floor record,
/// one alone or three together, and the call publishes 160 bytes for each.
fn caps_of_0_and_160_publish_floors(mode: HostMode) {
    for cap in [0, 160] {
        let genesis = create_genesis_config(100_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let owner = Pubkey::new_unique();
        let mut feed = feed_on(mode, product(cap), &owner);
        for lens in [&[2_000][..], &[2_000, 0, 700][..]] {
            let call = transfers(&mut feed, &bank, &owner, lens, cap);
            let count = lens.len() as u64;
            assert_eq!(
                (call.bytes, call.floors, call.truncated),
                (160 * count, count, count)
            );
            for row in &call.rows {
                assert_eq!((row.bytes, row.writes), (160, 0), "cap {cap}");
                assert!(row.writes_truncated && row.body_omitted, "cap {cap}");
            }
        }
        feed.finish();
    }
}

#[test]
fn caps_of_0_and_160_publish_floors_on_the_validator_route() {
    isolated(
        "call_lists::caps_of_0_and_160_publish_floors_on_the_validator_route",
        || caps_of_0_and_160_publish_floors(HostMode::Validator),
    );
}

#[test]
fn caps_of_0_and_160_publish_floors_on_the_stock_route() {
    isolated(
        "call_lists::caps_of_0_and_160_publish_floors_on_the_stock_route",
        || caps_of_0_and_160_publish_floors(HostMode::Stock),
    );
}

/// The bytes of a call never pass `max(cap, 160 × matches)` ([`publish`]
/// checks it), for caps from nothing to more than the call wants: five
/// matches, three of them with data. From the cap that holds the five
/// lists (2,560 bytes) on, no record loses its list; from the cap that
/// holds everything, nothing is cut.
fn the_bytes_of_a_call_never_pass_the_limit(mode: HostMode) {
    let lens = [3_000, 0, 700, 0, 1_500];
    let lists = 5 * PLAIN;
    // Each record's data is padded to 8 bytes and the record to 16.
    let wanted = lens
        .iter()
        .map(|len| (PLAIN + *len as u64).next_multiple_of(16))
        .sum::<u64>();
    let mut before = 0;
    for cap in [
        0,
        1,
        159,
        160,
        161,
        479,
        480,
        799,
        800,
        801,
        1_024,
        1_536,
        2_047,
        2_048,
        2_559,
        2_560,
        2_561,
        3_072,
        4_096,
        6_000,
        wanted - 1,
        wanted,
        wanted + 1,
        12_000,
    ] {
        let genesis = create_genesis_config(100_000 * LAMPORTS_PER_SOL);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let owner = Pubkey::new_unique();
        let mut feed = feed_on(mode, product(cap), &owner);
        let call = transfers(&mut feed, &bank, &owner, &lens, cap);
        eprintln!(
            "cap {cap}: {} bytes, truncated {}, floors {}",
            call.bytes, call.truncated, call.floors
        );
        if cap >= lists {
            call.assert_every_list(&format!("cap {cap}"));
            // All of the cap that whole 16-byte units allow.
            assert_eq!(call.bytes, (cap & !15).min(wanted), "cap {cap}");
        } else {
            assert!(call.rows.iter().any(|row| !row.has_its_list()), "cap {cap}");
        }
        assert_eq!(call.truncated == 0, cap >= wanted, "cap {cap}");
        // A larger cap never publishes less.
        assert!(call.bytes >= before, "cap {cap}");
        before = call.bytes;
        feed.finish();
    }
}

#[test]
fn the_bytes_of_a_call_never_pass_the_limit_on_the_validator_route() {
    isolated(
        "call_lists::the_bytes_of_a_call_never_pass_the_limit_on_the_validator_route",
        || the_bytes_of_a_call_never_pass_the_limit(HostMode::Validator),
    );
}

#[test]
fn the_bytes_of_a_call_never_pass_the_limit_on_the_stock_route() {
    isolated(
        "call_lists::the_bytes_of_a_call_never_pass_the_limit_on_the_stock_route",
        || the_bytes_of_a_call_never_pass_the_limit(HostMode::Stock),
    );
}
