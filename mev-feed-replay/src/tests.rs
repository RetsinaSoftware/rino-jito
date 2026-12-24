#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[path = "../tests/common/mod.rs"]
mod common;

use {
    crate::{
        ahead::ReadAhead,
        files::{Files, place},
        make::{self, from_recording},
        model::{Answer, Found, Model, Watch},
        numbers::Counted,
        order::{Item, Ordered, What},
        rings::{Lost, Rings},
        scan::Scan,
        select::{Chosen, Recorded, choose},
    },
    common::*,
    mev_api::wire::{
        FeedItem, FeedRecord, KIND_TX_COMMIT, LossCauseCode, SUB_FULL_WRITE_SET, SUB_WANT_DESHRED,
        SubscribeHeader, SubscribeView, encode_subscribe,
    },
    mev_feed_file::{read::Reader, start},
    mev_host::Filter,
    std::{
        collections::BTreeMap,
        path::Path,
        time::{Duration, Instant},
    },
    tempfile::TempDir,
};

fn dir() -> TempDir {
    tempfile::tempdir().unwrap()
}

fn items(dir: &Path) -> Vec<Item> {
    let mut ordered = Ordered::new(Reader::open(dir, ID).unwrap());
    std::iter::from_fn(|| ordered.next_item().unwrap()).collect()
}

/// What an account is in truth against what the model says, or says it was
/// last. `None`: the model does not know.
fn right(files: &Files, truth: Option<&Account>, answer: &Answer) -> Option<bool> {
    match answer.found {
        Found::Unknown => None,
        Found::Missing => Some(truth.is_none()),
        Found::Account(version) => {
            let mut data = Vec::new();
            files.read(&version.data, &mut data).unwrap();
            let told = Account {
                owner: version.owner,
                lamports: version.lamports,
                data,
            };
            Some(truth == Some(&told))
        }
    }
}

/// Every bank that was there after a slot, and its accounts then.
type Moment = (u64, Bank, BTreeMap<Bank, Accounts>);

fn moment(chain: &Chain) -> Moment {
    let banks = chain
        .banks
        .iter()
        .map(|(bank, truth)| (*bank, truth.accounts.clone()))
        .collect();
    (chain.now, chain.root, banks)
}

#[derive(Default)]
struct Count {
    told: u64,
    /// Told only as what it was last.
    stale: u64,
    unknown: u64,
    /// Not told although nothing was lost and everything had been read.
    unknown_after_mark: u64,
}

/// Follows the recording and asks for every key in every bank after every
/// slot. A wrong answer fails, also one that is only what the account was
/// last: the story has no writer that is not recorded.
fn check(dir: &Path, moments: &[Moment]) -> Count {
    let files = Files::new(dir, ID);
    let header = Reader::open(dir, ID).unwrap().header().clone();
    let watch = Watch::new(&SubscribeView::parse(&header.subscription).unwrap());
    let mut model = Model::new(watch);
    model.expect(&Scan::of(dir, ID).unwrap().losses);
    let mut learner = make::Learner::new(model);
    let mut items = items(dir).into_iter().peekable();
    let mut count = Count::default();
    let mut marked = false;
    for (now, root, banks) in moments {
        while let Some(item) = items.next_if(|item| item.due <= *now) {
            marked |= matches!(item.what, What::Mark(_));
            learner.take(&item);
        }
        let model = learner.model();
        for (bank, accounts) in banks {
            for key in keys() {
                let answer = model.find(*bank, &key);
                match right(&files, accounts.get(&key), &answer) {
                    Some(true) if answer.stale.is_some() => {
                        assert_eq!(answer.found, Found::Missing);
                        count.stale += 1;
                    }
                    Some(true) => count.told += 1,
                    Some(false) => panic!("{bank:?} {key:?}: {answer:?}"),
                    None => {
                        count.unknown += 1;
                        count.unknown_after_mark += u64::from(marked);
                    }
                }
            }
        }
        if marked {
            assert_eq!(model.root(), Some(*root));
            let known: Vec<Bank> = model.banks().into_iter().map(|(bank, _)| bank).collect();
            assert_eq!(known, banks.keys().copied().collect::<Vec<_>>());
        }
    }
    count
}

/// No record comes after these, so no sequence shows them.
#[test]
fn losses_at_the_end_are_found_by_their_report() {
    let dir = dir();
    let mut chain = Chain::new(&Accounts::new());
    chain.banks_reply();
    let one = [(key(1), account(1, b"one"))];
    let bank = chain.create(102, (101, 2));
    chain.commit(bank, POOL_A, &one);
    let of_a = chain.now;
    chain.commit(bank, POOL_B, &one);
    let of_b = chain.now;
    chain.lose(POOL_A, 3);
    chain.lose_in_recorder(POOL_B, 40);
    chain.lose(STORES, 2);
    chain.write(dir.path());
    let lost: Vec<_> = items(dir.path())
        .into_iter()
        .filter_map(|item| match item.what {
            What::Lost { count, since, .. } => Some((item.ring, count, since)),
            _ => None,
        })
        .collect();
    assert_eq!(
        lost,
        vec![(STORES, 2, 0), (POOL_A, 3, of_a), (POOL_B, 40, of_b)]
    );
}

/// The host counts up for each record of ring 2 too. Raised to the floor
/// after every item it still never passes a write that is to come.
#[test]
fn the_host_never_counts_past_a_write_to_come() {
    let dir = dir();
    let mut chain = Chain::new(&Accounts::new());
    chain.banks_reply();
    let bank = chain.create(102, (101, 2));
    let one = account(1, b"one");
    for round in 0..50 {
        // Two transactions take their numbers first and come late.
        let first = chain.commit_seq;
        chain.commit_seq += 2;
        for _ in 0..round % 5 {
            chain.standalone(bank, key(1), &one);
        }
        chain.lose(STORES, 1);
        chain.commit_seq += 1;
        let next = std::mem::replace(&mut chain.commit_seq, first + 1);
        chain.commit(bank, POOL_A, &[(key(2), one.clone())]);
        chain.standalone_at(bank, key(3), &one, next);
        chain.commit_seq = first;
        chain.commit(bank, POOL_B, &[(key(2), one.clone())]);
        chain.commit_seq = next + 1;
    }
    chain.write(dir.path());
    let mut host = 0;
    for item in items(dir.path()) {
        match &item.what {
            What::Record { kind, payload, .. } if matches!(*kind, 1 | 2) => {
                let seq = u64::from_le_bytes(payload[24..32].try_into().unwrap());
                assert!(host <= seq, "{host} {seq}");
                host += u64::from(item.ring == STORES);
            }
            What::Lost { count, .. } if item.ring == STORES => host += count,
            _ => {}
        }
        host = host.max(item.floor.unwrap_or(0));
    }
    // One above the last write, for good.
    assert_eq!(host, chain.commit_seq);
}

/// A quiet time, then two writes of which the one with the higher number
/// comes first, with a `CAUGHT_UP` between them. In the quiet time the
/// host stands one above the last write, as the validator does.
#[test]
fn a_quiet_time_does_not_hide_a_lower_write() {
    let dir = dir();
    let mut chain = Chain::new(&Accounts::new());
    chain.banks_reply();
    let one = [(key(1), account(1, b"one"))];
    let bank = chain.create(102, (101, 2));
    for _ in 0..20 {
        chain.commit(bank, POOL_A, &one);
        chain.sweep();
        chain.now += 400_000_000;
        // Nothing comes, and the runner says so.
        chain.sweep();
        let first = chain.commit_seq;
        chain.commit_seq = first + 1;
        chain.commit(bank, POOL_A, &one);
        chain.sweep();
        chain.commit_seq = first;
        chain.commit(bank, POOL_B, &one);
        chain.commit_seq = first + 2;
        chain.now += 50_000_000;
    }
    chain.write(dir.path());
    let (mut host, mut last, mut quiet) = (0, 0, 0);
    let mut before = 0;
    for item in items(dir.path()) {
        if item.due > before + 300_000_000 && last > 0 {
            assert_eq!(host, last + 1);
            quiet += 1;
        }
        before = item.due;
        if let What::Record {
            kind: KIND_TX_COMMIT,
            payload,
            ..
        } = &item.what
        {
            let seq = u64::from_le_bytes(payload[24..32].try_into().unwrap());
            assert!(host <= seq, "{host} {seq}");
            last = last.max(seq);
        }
        host = host.max(item.floor.unwrap_or(0));
    }
    assert_eq!((host, quiet), (chain.commit_seq, 20));
}

/// Without a loss the order of publication comes out exactly, and the
/// floor is never above a write that is still to come.
#[test]
fn records_come_in_the_order_they_were_published() {
    for seed in 1..10 {
        let dir = dir();
        let mut chain = story(seed, 30, |_, _| ());
        chain.write(dir.path());
        let mut published = chain.published.iter();
        let items = items(dir.path());
        for item in &items {
            if let What::Record { kind, payload, .. } = &item.what {
                let expected = published.next().unwrap();
                assert_eq!(
                    (item.ring, item.seq, *kind),
                    (expected.ring, expected.seq, expected.kind)
                );
                assert_eq!(payload, &expected.payload);
            } else {
                assert!(matches!(item.what, What::Mark(_)));
            }
        }
        assert!(published.next().is_none());
        let seq_of = |item: &Item| match &item.what {
            What::Record { kind, payload, .. } if matches!(*kind, 1 | 2) => {
                Some(u64::from_le_bytes(payload[24..32].try_into().unwrap()))
            }
            _ => None,
        };
        let mut least = None;
        for item in items.iter().rev() {
            assert!(item.floor.is_none() || item.floor <= least.or(item.floor));
            least = match (least, seq_of(item)) {
                (Some(least), Some(seq)) => Some(std::cmp::min(least, seq)),
                (least, seq) => least.or(seq),
            };
        }
        assert!(items.iter().filter(|item| item.floor.is_some()).count() > 100);
    }
}

/// Whoever lost them, missing records are found where they are missing.
#[test]
fn losses_are_found_by_their_sequence() {
    let dir = dir();
    let mut chain = Chain::new(&Accounts::new());
    chain.banks_reply();
    let one = [(key(1), account(1, b"one"))];
    let bank = chain.create(102, (101, 2));
    chain.commit(bank, POOL_A, &one);
    let since = chain.now;
    chain.lose(POOL_A, 3);
    chain.commit(bank, POOL_A, &one);
    chain.commit(bank, POOL_B, &one);
    let of_b = chain.now;
    chain.lose_in_recorder(POOL_B, 40);
    chain.lose(POOL_B, 2);
    chain.commit(bank, POOL_B, &one);
    chain.lose(STORES, 5);
    chain.standalone(bank, key(1), &one[0].1);
    chain.now += 1;
    chain.runner_loss(EVENTS, LossCauseCode::EventsContention, 1);
    chain.write(dir.path());
    let lost: Vec<_> = items(dir.path())
        .into_iter()
        .filter_map(|item| match item.what {
            What::Lost { count, since, .. } => Some((item.ring, count, since)),
            What::LostOutsideRings { cause, count } => Some((item.ring, count, u64::from(cause))),
            _ => None,
        })
        .collect();
    assert_eq!(
        lost,
        vec![
            (POOL_A, 3, since),
            (POOL_B, 42, of_b),
            (STORES, 5, 0),
            (EVENTS, 1, 3)
        ]
    );
}

/// Whether a missing one is still missing is sure only of subscribed keys.
#[test]
fn every_account_is_told_once_all_were_read() {
    for (seed, by_key) in (1..20).flat_map(|seed| [(seed, false), (seed, true)]) {
        let dir = dir();
        let mut moments = Vec::new();
        let mut chain = story(seed, 40, |chain, _| moments.push(moment(chain)));
        if by_key {
            // This selects nothing more: the owner of all is subscribed.
            chain.accounts = keys();
        }
        chain.write(dir.path());
        let count = check(dir.path(), &moments);
        assert_eq!(count.unknown_after_mark, 0, "seed {seed}");
        assert_eq!(count.stale == 0, by_key, "seed {seed}");
        assert!(count.told > 1_000, "{}", count.told);
    }
}

/// With losses, short copies and short records the model may not know, but
/// what it says is right. What was read again is known again.
#[test]
fn after_a_loss_nothing_wrong_is_told() {
    let (mut told, mut unknown) = (0, 0);
    for seed in 1..40 {
        let dir = dir();
        let mut moments = Vec::new();
        let mut random = Random(seed * 7_919);
        let mut chain = story(seed, 60, |chain, bank| {
            moments.push(moment(chain));
            let next = chain.create(bank.0 + 1_000, bank);
            let write = |random: &mut Random| {
                let key = keys()[usize::try_from(random.below(12)).unwrap()];
                (key, account(7, &[random.below(250) as u8; 64]))
            };
            let two = [write(&mut random), write(&mut random)];
            match random.below(8) {
                0 => chain.commit_lost(next, POOL_A, &two),
                1 => chain.commit_lost(next, POOL_B, &two),
                2 => {
                    chain.store(next, &two);
                    chain.lose_in_recorder(POOL_B, 1);
                }
                3 => {
                    chain.copy = Some(8);
                    chain.commit(next, POOL_A, &two);
                    chain.copy = None;
                }
                4 if two[0].0 != two[1].0 => chain.commit_truncated(next, POOL_A, &two, 1),
                5 => {
                    let root = chain.root.0;
                    chain.accounts_reply(&keys());
                    assert!(root > 0);
                }
                _ => {}
            }
            chain.freeze(next);
            chain.sweep();
            moments.push(moment(chain));
        });
        chain.write(dir.path());
        let count = check(dir.path(), &moments);
        told += count.told;
        unknown += count.unknown_after_mark;
    }
    assert!(told > 100_000 && unknown > 1_000, "{told} {unknown}");
}

/// The start file of a recording is the truth of its bank, for any slot
/// one asks for.
#[test]
fn a_start_file_has_the_accounts_of_its_bank() {
    for from_slot in [0, 120, 150] {
        let dir = dir();
        let mut truths = BTreeMap::new();
        let mut chain = story(5, 60, |chain, _| {
            for (bank, truth) in &chain.banks {
                if truth.frozen {
                    truths.insert(*bank, truth.accounts.clone());
                }
            }
        });
        // Else the missing ones would be stale too.
        chain.accounts = keys();
        chain.write(dir.path());
        let path = dir.path().join("start");
        let made = from_recording(dir.path(), ID, from_slot, &path).unwrap();
        assert!(made.bank.0 >= from_slot.max(101), "{made:?}");
        // The payer, once it has written.
        assert_eq!(made.stale, u64::from(made.bank.0 > 101));
        assert_eq!(made.unknown.len(), 0);
        let scan = Scan::of(dir.path(), ID).unwrap();
        let mut reading = start::Reading::open(&path).unwrap();
        assert_eq!(scan.join(&reading.bank()), Ok(made.bank));
        let mut files = Files::new(dir.path(), ID);
        let mut given = BTreeMap::new();
        files
            .load_start(&path, &mut reading, |key, version, as_of| {
                given.insert(key, (version, as_of));
            })
            .unwrap();
        let truth = &truths[&made.bank];
        for key in keys() {
            let (version, as_of) = given[&key];
            assert_eq!(as_of, made.bank.0);
            match truth.get(&key) {
                None => assert_eq!(version.lamports, 0),
                Some(account) => {
                    let mut data = Vec::new();
                    files.read(&version.data, &mut data).unwrap();
                    assert_eq!(
                        (version.owner, version.lamports),
                        (account.owner, account.lamports)
                    );
                    assert_eq!(data, account.data);
                }
            }
        }
    }
}

/// What was stale when the start file was made is stale after it was
/// loaded, also in the start bank, if the last recorded write is there.
#[test]
fn what_is_stale_stays_stale_through_a_start_file() {
    let dir = dir();
    let mut chain = story(5, 60, |_, _| ());
    chain.write(dir.path());
    let path = dir.path().join("start");
    let made = from_recording(dir.path(), ID, 120, &path).unwrap();
    let header = Reader::open(dir.path(), ID).unwrap().header().clone();
    let watch = Watch::new(&SubscribeView::parse(&header.subscription).unwrap());
    let mut model = Model::at(watch, made.bank, (0, 0));
    let mut reading = start::Reading::open(&path).unwrap();
    Files::new(dir.path(), ID)
        .load_start(&path, &mut reading, |key, version, as_of| {
            model.give(key, version, as_of);
        })
        .unwrap();
    let stale: Vec<_> = model
        .known()
        .into_iter()
        .filter(|(_, answer)| answer.stale.is_some())
        .collect();
    assert_eq!(stale.len() as u64, made.stale);
    // The payer wrote in the start bank, and some keys are closed.
    let payer = stale.iter().find(|(key, _)| *key == PAYER).unwrap();
    assert_eq!(payer.1.stale, Some(made.bank.0));
    assert!(matches!(payer.1.found, Found::Account(_)));
    let missing = |answer: &Answer| answer.found == Found::Missing;
    assert!(stale.iter().any(|(_, answer)| missing(answer)));
}

#[test]
fn a_start_file_that_does_not_join_is_refused() {
    let dir = dir();
    let mut chain = story(3, 30, |_, _| ());
    chain.write(dir.path());
    let scan = Scan::of(dir.path(), ID).unwrap();
    let bank = |slot, bank_id| start::Bank {
        slot,
        bank_id,
        source: start::SOURCE_SNAPSHOT,
    };
    // 101 was being written to before the subscription.
    let error = scan.join(&bank(100, 1)).unwrap_err();
    assert!(
        error.contains("a start file of slot 101 or later"),
        "{error}"
    );
    // An archive does not know the bank's id; the recording does.
    assert_eq!(scan.join(&bank(101, start::NO_BANK_ID)), Ok((101, 2)));
    let error = scan.join(&bank(101, 77)).unwrap_err();
    assert!(error.contains("not a root of this recording"), "{error}");
    let error = scan.join(&bank(99, start::NO_BANK_ID)).unwrap_err();
    assert!(error.contains("go from 100 to"), "{error}");
}

#[test]
fn without_a_mark_there_is_no_start_file() {
    let dir = dir();
    let mut chain = Chain::new(&Accounts::new());
    chain.banks_reply();
    chain.write(dir.path());
    let path = dir.path().join("start");
    let error = from_recording(dir.path(), ID, 0, &path).unwrap_err();
    assert!(
        error.to_string().contains("did not get to read all keys"),
        "{error}"
    );
    assert!(!path.exists());
}

/// An account of a program that is not subscribed holds for the bank it
/// was read from and not after it.
#[test]
fn an_account_nobody_watches_is_stale_at_once() {
    let dir = dir();
    let other = |data: &[u8]| Account {
        owner: OTHER,
        lamports: 1,
        data: data.to_vec(),
    };
    let first: Accounts = [(key(1), other(b"unwatched")), (WATCHED, other(b"by key"))].into();
    let mut chain = Chain::new(&first);
    chain.banks_reply();
    chain.freeze((101, 2));
    let next = chain.create(102, (101, 2));
    chain.set_root((101, 2));
    chain.accounts_reply(&[key(1), WATCHED]);
    chain.write(dir.path());
    let header = Reader::open(dir.path(), ID).unwrap().header().clone();
    let watch = Watch::new(&SubscribeView::parse(&header.subscription).unwrap());
    let mut learner = make::Learner::new(Model::new(watch));
    for item in items(dir.path()) {
        learner.take(&item);
    }
    let model = learner.model();
    assert_eq!(model.find((101, 2), &key(1)).stale, None);
    assert_eq!(model.find(next, &key(1)).stale, Some(101));
    assert!(matches!(model.find(next, &key(1)).found, Found::Account(_)));
    assert_eq!(model.find(next, &WATCHED).stale, None);
    assert_eq!(model.find(next, &key(9)).found, Found::Unknown);
}

/// Closed or read as missing, then made by a program that is not
/// subscribed, in a transaction that is not recorded.
#[test]
fn a_missing_account_can_have_come_back_unseen() {
    for by_key in [false, true] {
        let dir = dir();
        let first: Accounts = [(key(1), account(1, b"mine"))].into();
        let mut chain = Chain::new(&first);
        if by_key {
            chain.accounts = vec![key(1), key(2)];
        }
        chain.banks_reply();
        chain.freeze((101, 2));
        let closing = chain.create(102, (101, 2));
        chain.set_root((101, 2));
        chain.accounts_reply(&[key(1), key(2)]);
        chain.commit(closing, POOL_A, &[(key(1), account(0, b""))]);
        chain.freeze(closing);
        let after = chain.create(103, closing);
        // With the keys subscribed this would be a record.
        let other = Account {
            owner: OTHER,
            lamports: 9,
            data: b"new".to_vec(),
        };
        chain.store(after, &[(key(1), other.clone()), (key(2), other)]);
        chain.freeze(after);
        chain.write(dir.path());
        let header = Reader::open(dir.path(), ID).unwrap().header().clone();
        let watch = Watch::new(&SubscribeView::parse(&header.subscription).unwrap());
        let mut learner = make::Learner::new(Model::new(watch));
        for item in items(dir.path()) {
            learner.take(&item);
        }
        let model = learner.model();
        // It was read here.
        let there = model.find((101, 2), &key(2));
        assert_eq!((there.found, there.stale), (Found::Missing, None));
        for (key, since) in [(key(1), 102), (key(2), 101)] {
            let answer = model.find(after, &key);
            assert_eq!(answer.found, Found::Missing);
            assert_eq!(answer.stale, (!by_key).then_some(since));
        }
        let closed = model.find(closing, &key(1));
        assert_eq!(closed.stale, (!by_key).then_some(102));
    }
}

/// Records of nearly 1 MiB: what waits for the replay stays within its
/// bytes, and all of it comes, in its order.
#[test]
fn reading_ahead_is_limited_in_bytes() {
    const MOST: usize = 4 << 20;
    let dir = dir();
    let mut chain = Chain::new(&Accounts::new());
    let bank = chain.create(102, (101, 2));
    for n in 0..24 {
        chain.commit(bank, POOL_A, &[(key(1), account(1, &vec![n; 1_000_000]))]);
    }
    chain.write(dir.path());
    let expected = items(dir.path());
    let reader = || Reader::open(dir.path(), ID).unwrap();
    let full = |reading: &ReadAhead| {
        let begin = Instant::now();
        while reading.waiting().1 < MOST - 1_100_000 {
            assert!(begin.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(1));
        }
        // Time to go on, if it did not stop.
        std::thread::sleep(Duration::from_millis(50));
        let (count, bytes) = reading.waiting();
        assert!(bytes <= MOST && count < 8, "{count} {bytes}");
    };
    let reading = ReadAhead::begin(reader(), MOST).unwrap();
    full(&reading);
    let mut read = Vec::new();
    while let Some(item) = reading.next().unwrap() {
        assert!(reading.waiting().1 <= MOST);
        read.push(item);
    }
    assert!(read == expected);
    assert!(reading.next().is_err(), "nothing comes behind the end");
    // A replay that stops early does not leave the thread waiting.
    let reading = ReadAhead::begin(reader(), MOST).unwrap();
    full(&reading);
    drop(reading);
    // A record longer than the limit goes alone.
    let reading = ReadAhead::begin(reader(), 1_000).unwrap();
    let mut count = 0;
    while let Some(item) = reading.next().unwrap() {
        assert_eq!(item, expected[count]);
        count += 1;
        let (waiting, bytes) = reading.waiting();
        assert!(bytes <= 1_000 || waiting == 1, "{waiting} {bytes}");
    }
    assert_eq!(count, expected.len());
}

fn filter(owners: &[Key], accounts: &[Key], flags: u32, most: u32) -> Filter {
    let mut body = vec![0u8; 4096];
    let header = SubscribeHeader {
        sub_version: 4,
        flags,
        max_account_bytes: most,
        ..SubscribeHeader::ZERO
    };
    let len = encode_subscribe(&mut body, &header, owners, accounts).unwrap();
    Filter::from_subscribe(&SubscribeView::parse(&body[..len]).unwrap(), 1 << 20).unwrap()
}

/// What a narrower subscription gets is, byte for byte, what a validator
/// would have published for it.
#[test]
fn a_narrower_subscription_gets_what_the_validator_would_send() {
    let write = |owner: Key, data: &[u8]| Account {
        owner,
        lamports: 3,
        data: data.to_vec(),
    };
    let writes = [
        (key(1), write(OWNER, &[1; 50])),
        (key(2), write(OTHER, &[2; 70])),
        (WATCHED, write(PROGRAM_OF_WATCHED, &[3; 20])),
        (
            key(3),
            Account {
                lamports: 0,
                ..write(OTHER, &[4; 9])
            },
        ),
    ];
    let publish = |owners: &[Key], accounts: &[Key], copy| {
        let mut chain = Chain::new(&Accounts::new());
        chain.owners = owners.to_vec();
        chain.accounts = accounts.to_vec();
        chain.copy = copy;
        chain.commit((101, 2), POOL_A, &writes);
        chain.standalone((101, 2), key(2), &writes[1].1);
        (chain.subscription(), chain.published.split_off(1))
    };
    let (subscription, wide) = publish(&[OWNER, OTHER], &[WATCHED], None);
    let recorded = Recorded::new(&SubscribeView::parse(&subscription).unwrap());
    let padded = |mut body: Vec<u8>| {
        body.resize(body.len().next_multiple_of(16), 0);
        Chosen::Instead(body)
    };
    let get = |filter: &Filter, index: usize| {
        let record = &wide[index];
        match choose(&recorded, filter, record.kind, &record.payload).unwrap() {
            Chosen::Instead(body) => padded(body),
            other => other,
        }
    };
    for (owners, accounts, most) in [
        (&[OWNER][..], &[][..], None),
        (&[OWNER, OTHER], &[], None),
        (&[OWNER], &[WATCHED], Some(16)),
    ] {
        let limit = most.map_or(u32::MAX, |most| u32::try_from(most).unwrap());
        let filter = filter(owners, accounts, 0, limit);
        assert_eq!(recorded.same_as(&filter), Ok(false));
        let (_, narrow) = publish(owners, accounts, most);
        assert_eq!(get(&filter, 0), Chosen::Instead(narrow[0].payload.clone()));
        let expected = if owners.contains(&OTHER) {
            Chosen::Instead(narrow[1].payload.clone())
        } else {
            Chosen::Skip
        };
        assert_eq!(get(&filter, 1), expected);
    }
    // Nothing of it is in the transaction.
    let elsewhere = filter(&[], &[WATCHED], 0, u32::MAX);
    let without = {
        let mut chain = Chain::new(&Accounts::new());
        chain.commit((101, 2), POOL_A, &writes[..1]);
        chain.published.pop().unwrap()
    };
    assert_eq!(
        choose(&recorded, &elsewhere, KIND_TX_COMMIT, &without.payload),
        Ok(Chosen::Skip)
    );
}

const PROGRAM_OF_WATCHED: Key = [0xC1; 32];

#[test]
fn a_wider_subscription_is_refused_by_name() {
    let chain = Chain::new(&Accounts::new());
    let subscription = chain.subscription();
    let recorded = Recorded::new(&SubscribeView::parse(&subscription).unwrap());
    let same = filter(&[OWNER], &[WATCHED], 0, u32::MAX);
    assert_eq!(recorded.same_as(&same), Ok(true));
    let wider = filter(
        &[OWNER, OTHER],
        &[key(1)],
        SUB_FULL_WRITE_SET | SUB_WANT_DESHRED,
        u32::MAX,
    );
    let error = recorded.same_as(&wider).unwrap_err();
    for part in [
        "1 owner programs",
        "1 accounts",
        "FULL_WRITE_SET",
        "WANT_DESHRED",
    ] {
        assert!(error.contains(part), "{error}");
    }
}

/// The place of an account's data is where the recording has it.
#[test]
fn the_place_of_data_is_its_place_in_the_file() {
    let dir = dir();
    let mut chain = Chain::new(&Accounts::new());
    let data: Vec<u8> = (0..200).collect();
    chain.commit((101, 2), POOL_A, &[(key(1), account(1, &data))]);
    chain.write(dir.path());
    let files = Files::new(dir.path(), ID);
    let mut seen = 0;
    for item in items(dir.path()) {
        let What::Record {
            kind,
            payload,
            location,
        } = &item.what
        else {
            continue;
        };
        if let Ok(FeedItem::Known {
            record: FeedRecord::TxCommit(view),
            ..
        }) = FeedRecord::parse(*kind, payload)
        {
            let write = view.writes().last().unwrap();
            let mut read = Vec::new();
            files
                .read(&place(payload, *location)(write.data()), &mut read)
                .unwrap();
            assert_eq!(read, data);
            seen += 1;
        }
    }
    assert_eq!(seen, 1);
}

/// Three records wait until a sweep takes them. The next one is published
/// at the moment the second is delivered, when only the third, the large
/// one, is still in the ring.
#[test]
fn the_highest_fill_of_a_ring_is_found() {
    let dir = dir();
    let mut chain = Chain::new(&Accounts::new());
    let bank = chain.create(102, (101, 2));
    let write = |len: usize| [(key(1), account(1, &vec![7; len]))];
    chain.commit(bank, POOL_A, &write(100));
    chain.commit(bank, POOL_A, &write(200));
    chain.commit(bank, POOL_A, &write(5_000));
    chain.commit(bank, POOL_B, &write(50));
    chain.sweep();
    // The sweep took these three, then one of the other ring and its own
    // CAUGHT_UP, 10 ns apart.
    let swept = chain.now;
    chain.now = swept - 30 - 1_000;
    chain.commit(bank, POOL_A, &write(3_000));
    chain.now = swept;
    chain.sweep();
    chain.commit(bank, POOL_A, &write(6_000));
    chain.lose(POOL_A, 3);
    chain.lose(POOL_A, 4);
    chain.runner_loss(POOL_A, LossCauseCode::Overrun, u64::MAX);
    chain.runner_loss(u32::MAX, LossCauseCode::NoRing, 9);
    chain.lose_in_recorder(POOL_B, 40);
    let lens: Vec<u64> = chain
        .published
        .iter()
        .filter(|record| record.ring == POOL_A)
        .map(|record| record.payload.len() as u64 + 16)
        .collect();
    chain.write(dir.path());

    let mut rings = Rings::default();
    rings
        .read(&mut Reader::open(dir.path(), ID).unwrap())
        .unwrap();
    let ring = &rings.rings[&POOL_A];
    assert_eq!((ring.records, ring.bytes), (5, lens.iter().sum()));
    // More than the first three together, and than the last one alone.
    assert_eq!(ring.highest_fill, lens[2] + lens[3]);
    assert!(lens[3] > lens[0] + lens[1] && lens[2] + lens[3] > lens[4]);
    let lost = |events, records, unknown| Lost {
        events,
        records,
        unknown,
    };
    assert_eq!(ring.lost, [(1, lost(2, 7, 0)), (4, lost(1, 0, 1))].into());
    assert_eq!(rings.rings[&u32::MAX].lost, [(2, lost(1, 9, 0))].into());
    let other = &rings.rings[&POOL_B];
    assert_eq!((other.records, other.gaps, other.in_gaps), (1, 1, 40));
    assert_eq!(other.highest_fill, other.bytes);
    let text = rings.to_string();
    assert!(text.contains("highest fill (est.)"), "{text}");
    assert!(text.contains("ring full: 7 records in 2 losses"), "{text}");
    assert!(
        text.contains("overrun: 0 records in 1 losses, 1 times"),
        "{text}"
    );
}

fn counted(chain: &mut Chain) -> (Counted, String) {
    let dir = dir();
    // Far enough behind the last write for all of them to count.
    chain.now += 200_000_000;
    chain.write(dir.path());
    let mut rings = Rings::default();
    rings
        .read(&mut Reader::open(dir.path(), ID).unwrap())
        .unwrap();
    (rings.numbers.count().unwrap(), rings.to_string())
}

/// Every way to lose a record accounts for its number, and only for one
/// that it can have had.
#[test]
fn numbers_in_no_record_and_no_loss_are_counted() {
    let one = [(key(1), account(1, b"one"))];
    let begin = || {
        let mut chain = Chain::new(&Accounts::new());
        chain.banks_reply();
        let bank = chain.create(102, (101, 2));
        chain.commit(bank, POOL_A, &one);
        chain.commit(bank, POOL_B, &one);
        (chain, bank)
    };
    // Records of both rings take turns, some lost, one number too many at
    // the end of each round if `hole`.
    for hole in [false, true] {
        let (mut chain, bank) = begin();
        let mut first = None;
        for _ in 0..50 {
            chain.commit_lost(bank, POOL_A, &one);
            chain.commit(bank, POOL_B, &one);
            chain.commit_lost(bank, POOL_A, &one);
            chain.commit_seq += 1;
            chain.lose_in_recorder(STORES, 1);
            chain.commit(bank, POOL_A, &one);
            chain.standalone(bank, key(1), &one[0].1);
            chain.commit_seq += 1;
            chain.runner_loss(u32::MAX, LossCauseCode::NoRing, 1);
            chain.commit(bank, POOL_B, &one);
            if hole {
                first = first.or(Some(chain.commit_seq));
                chain.commit_seq += 1;
            }
            chain.commit(bank, POOL_A, &one);
            chain.sweep();
        }
        let (counted, text) = counted(&mut chain);
        assert_eq!((counted.from, counted.to), (5_000, chain.commit_seq - 1));
        assert_eq!(counted.missing, if hole { 250 } else { 200 });
        assert_eq!(counted.open, if hole { 50 } else { 0 });
        // A loss without a ring fits any hole, and the first ones get it.
        assert!(counted.first_open >= first, "{counted:?}");
        assert!(text.contains("neither in a loss"), "{text}");
    }
    // The loss is on the ring, but ahead of the hole.
    let (mut chain, bank) = begin();
    chain.commit_lost(bank, POOL_A, &one);
    chain.commit(bank, POOL_A, &one);
    let hole = chain.commit_seq;
    chain.commit_seq += 3;
    chain.lose(POOL_B, 1);
    chain.commit(bank, POOL_A, &one);
    let (found, _) = counted(&mut chain);
    assert_eq!((found.missing, found.open), (4, 2));
    assert_eq!(found.first_open, Some(hole + 1));
    // Losses that took no number, and those of replies, account for none.
    let (mut chain, bank) = begin();
    chain.commit_seq += 1;
    chain.runner_loss(EVENTS, LossCauseCode::EventsContention, 5);
    chain.lose(K, 5);
    chain.commit(bank, POOL_A, &one);
    let (found, _) = counted(&mut chain);
    assert_eq!((found.missing, found.open), (1, 1));
    // An overrun does not know how many.
    let (mut chain, bank) = begin();
    chain.commit_seq += 1_000;
    chain.runner_loss(POOL_A, LossCauseCode::Overrun, u64::MAX);
    chain.commit(bank, POOL_A, &one);
    let (found, _) = counted(&mut chain);
    assert_eq!((found.missing, found.open), (1_000, 0));
}

/// The last sweep can have left a ring that was not looked at: what is
/// newer than 100 ms before the last `CAUGHT_UP` is not counted.
#[test]
fn numbers_at_the_end_of_a_recording_are_left_out() {
    let dir = dir();
    let mut chain = Chain::new(&Accounts::new());
    let bank = chain.create(102, (101, 2));
    let one = [(key(1), account(1, b"one"))];
    chain.commit(bank, POOL_A, &one);
    let last = chain.commit_seq - 1;
    chain.now += 150_000_000;
    chain.commit_seq += 7;
    chain.commit(bank, POOL_A, &one);
    chain.write(dir.path());
    let mut rings = Rings::default();
    rings
        .read(&mut Reader::open(dir.path(), ID).unwrap())
        .unwrap();
    let found = rings.numbers.count().unwrap();
    assert_eq!((found.from, found.to, found.missing), (5_000, last, 0));
    assert_eq!(Rings::default().numbers.count(), None);
}

#[test]
fn select_handles_deshred_wire_tx_and_deshred_all_narrowing() {
    use mev_api::wire::{
        DESHRED_ENTRY_FRAMED, DeshredWireTx, FeedPrefix, KIND_DESHRED_WIRE_TX, SUB_DESHRED_ALL,
        SUB_WANT_DESHRED, SubscribeHeader, SubscribeView, encode_deshred_wire_tx, encode_subscribe,
    };

    let make_sub = |flags: u32| {
        let mut buf = vec![0u8; SubscribeHeader::SIZE];
        let header = SubscribeHeader {
            sub_version: 1,
            flags,
            max_account_bytes: u32::MAX,
            num_owner_programs: 0,
            num_accounts: 0,
        };
        let n = encode_subscribe(&mut buf, &header, &[], &[]).unwrap();
        buf.truncate(n);
        buf
    };
    let rec_all = make_sub(SUB_WANT_DESHRED | SUB_DESHRED_ALL);
    let rec_want = make_sub(SUB_WANT_DESHRED);
    let recorded_all = Recorded::new(&SubscribeView::parse(&rec_all).unwrap());
    let recorded_want = Recorded::new(&SubscribeView::parse(&rec_want).unwrap());

    let f_all =
        mev_host::Filter::from_subscribe(&SubscribeView::parse(&rec_all).unwrap(), u32::MAX)
            .unwrap();
    let f_want =
        mev_host::Filter::from_subscribe(&SubscribeView::parse(&rec_want).unwrap(), u32::MAX)
            .unwrap();
    let f_none =
        mev_host::Filter::from_subscribe(&SubscribeView::parse(&make_sub(0)).unwrap(), u32::MAX)
            .unwrap();

    assert_eq!(recorded_all.same_as(&f_all), Ok(true));
    assert_eq!(recorded_all.same_as(&f_want), Ok(false));
    assert_eq!(recorded_all.same_as(&f_none), Ok(false));
    assert!(recorded_want.same_as(&f_all).is_err());

    let wire = [0x11u8; 16];
    let mut payload = [0u8; 256];
    let fixed = DeshredWireTx {
        prefix: FeedPrefix {
            publish_ns: 1,
            slot: 200,
            bank_id: 0,
            commit_seq: 0,
        },
        shred_start: 0,
        shred_end_exclusive: 1,
        signature: [0x22; 64],
        wire_len: wire.len() as u32,
        deshred_flags: DESHRED_ENTRY_FRAMED,
    };
    let n = encode_deshred_wire_tx(&mut payload, &fixed, &wire).unwrap();
    assert_eq!(
        choose(&recorded_all, &f_none, KIND_DESHRED_WIRE_TX, &payload[..n]),
        Ok(Chosen::Skip)
    );
    assert_eq!(
        choose(&recorded_all, &f_want, KIND_DESHRED_WIRE_TX, &payload[..n]),
        Ok(Chosen::AsRecorded)
    );
}

/// A gap or loss on a `KIND_DESHRED_WIRE_TX` ring must not panic in
/// `Player::lost`, must not damage the account model baseline, and must be
/// counted under `lost_not_played` (with `lost_as_recorded == 0`).
#[test]
fn deshred_wire_tx_ring_loss_does_not_panic_or_damage_baseline() {
    use {
        crate::{
            answers::Leniency,
            is_account_ring,
            replay::{Mode, Options, Prepared},
        },
        mev_api::{
            layout::RING_INJECT_RESULTS,
            wire::{
                KIND_ACCOUNT_WRITE, KIND_DESHRED_TX, KIND_DESHRED_WIRE_TX, KIND_INJECT_RESULT,
                KIND_QUERY_REPLY, SUB_DESHRED_ALL, SUB_WANT_DESHRED,
            },
        },
        std::sync::{Arc, atomic::AtomicBool},
    };

    // Confirm ring/kind classification consistency:
    // - dedicated deshred ring (`KIND_DESHRED_WIRE_TX`) is non-account
    // - legacy `KIND_DESHRED_TX` can share a commit pool ring, so stays account-bearing
    assert!(!is_account_ring(POOL_A, KIND_DESHRED_WIRE_TX));
    assert!(is_account_ring(POOL_A, KIND_TX_COMMIT));
    assert!(is_account_ring(POOL_A, KIND_DESHRED_TX));
    assert!(is_account_ring(STORES, KIND_ACCOUNT_WRITE));
    assert!(!is_account_ring(K, KIND_QUERY_REPLY));
    assert!(!is_account_ring(RING_INJECT_RESULTS, KIND_INJECT_RESULT));

    let dir = dir();
    let initial: Accounts = [
        (key(1), account(100, b"initial-1")),
        (key(2), account(200, b"initial-2")),
    ]
    .into();
    let mut chain = Chain::new(&initial);
    chain.flags = SUB_WANT_DESHRED | SUB_DESHRED_ALL;
    chain.accounts = vec![key(1), key(2)];
    chain.banks_reply();
    chain.freeze((101, 2));
    chain.set_root((101, 2));
    chain.accounts_reply(&[key(1), key(2)]);
    chain.mark(101, 2);

    // Live bank built on top of the rooted start bank (101, 2).
    let live_bank = chain.create(102, (101, 2));
    chain.deshred_wire_tx(POOL_A, 102, 0, &[0xAA; 16]);
    chain.commit(live_bank, POOL_B, &[(key(1), account(150, b"updated-1"))]);
    // Runner-reported deshred loss (tagged LOSS_FLAG_DESHRED) and recorder gap
    // on the dedicated deshred ring while `live_bank` is active.
    chain.lose_deshred(POOL_A, 3);
    chain.deshred_wire_tx(POOL_A, 102, 4, &[0xBB; 16]);
    chain.lose_in_recorder(POOL_A, 2);
    chain.deshred_wire_tx(POOL_A, 102, 7, &[0xCC; 16]);
    // Trailing loss on the dedicated deshred ring with no following record.
    chain.lose_deshred(POOL_A, 4);
    // Deshred-flagged loss on a ring that never carried any surviving record.
    chain.lose_deshred(POOL_A + 1, 1);
    chain.sweep();
    chain.write(dir.path());

    let start_path = dir.path().join("start");
    let made = from_recording(dir.path(), ID, 101, &start_path).unwrap();
    assert_eq!(made.bank, (101, 2));
    assert!(made.unknown.is_empty());

    let scan = Scan::of(dir.path(), ID).unwrap();
    assert!(
        scan.losses.is_empty(),
        "deshred ring losses must not enter scan.losses: {:?}",
        scan.losses
    );
    assert_eq!(scan.pool_top, POOL_B);

    let options = Options {
        dir: dir.path().to_path_buf(),
        recording: ID,
        start: start_path,
        socket: dir.path().join("replay.sock"),
        mode: Mode::Fast,
        ring_bytes: None,
        leniency: Leniency::default(),
        table: None,
        unanswered: None,
        linger: Duration::ZERO,
        exit: Arc::new(AtomicBool::new(false)),
    };
    let prepared = Prepared::new(options).unwrap();
    let (has_pool, report) = prepared
        .replay_losses_for_test(POOL_A, |model| {
            // Both the newly written key and the untouched baseline key in
            // `live_bank` remain exact and undamaged.
            let updated = model.find(live_bank, &key(1));
            assert!(
                matches!(updated.found, Found::Account(v) if v.lamports == 150)
                    && updated.stale.is_none(),
                "written account damaged: {updated:?}"
            );
            let untouched = model.find(live_bank, &key(2));
            assert!(
                matches!(untouched.found, Found::Account(v) if v.lamports == 200)
                    && untouched.stale.is_none(),
                "baseline account damaged: {untouched:?}"
            );
        })
        .unwrap();

    // Precondition of the P2 bug: `self.pools` covers the deshred ring.
    assert!(has_pool);
    assert_eq!(report.lost_not_played, 3 + 2 + 4 + 1);
    assert_eq!(report.lost_as_recorded, 0);

    // Also verify `Numbers` does not use deshred ring losses to cover a
    // missing commit_seq hole.
    let dir2 = self::dir();
    let mut chain2 = Chain::new(&Accounts::new());
    chain2.flags = SUB_WANT_DESHRED | SUB_DESHRED_ALL;
    chain2.banks_reply();
    let bank2 = chain2.create(102, (101, 2));
    let one = [(key(1), account(1, b"one"))];
    chain2.commit(bank2, POOL_B, &one);
    chain2.deshred_wire_tx(POOL_A, 102, 0, &[0xDD; 16]);
    chain2.commit_seq += 1; // real unexplained commit_seq hole
    chain2.lose_deshred(POOL_A, 5);
    chain2.deshred_wire_tx(POOL_A, 102, 6, &[0xEE; 16]);
    chain2.commit(bank2, POOL_B, &one);
    chain2.now += 200_000_000;
    chain2.write(dir2.path());
    let mut rings = Rings::default();
    rings
        .read(&mut Reader::open(dir2.path(), ID).unwrap())
        .unwrap();
    let counted = rings.numbers.count().unwrap();
    assert_eq!((counted.missing, counted.open), (1, 1));
}
