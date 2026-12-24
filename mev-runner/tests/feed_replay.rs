//! The replay (`mev-feed-replay`) towards the real `mev-runner`: what a
//! recorder records of a replay is what was recorded first, its questions
//! get the truth, and the placeholder module settles on it.
#![cfg(target_os = "linux")]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    // Shared with fixtures that use other parts of it.
    dead_code
)]

#[path = "../../mev-feed-replay/tests/common/mod.rs"]
mod common;
#[path = "e2e/harness.rs"]
mod harness;

use {
    common::*,
    harness::{Runner, RunnerArgs, SOCKET_NAME, TempDir, hex, placeholder_so, wait_until},
    mev_api::wire::{
        BankEventKind, FeedItem, FeedRecord, KIND_ACCOUNT_WRITE, KIND_BANK_EVENT, KIND_CAUGHT_UP,
        KIND_LOSS, KIND_TX_COMMIT, LossCauseCode,
    },
    mev_feed_file::{
        ENTRY_RECORD,
        read::{Reader, recordings},
    },
    mev_feed_replay::{
        answers::Leniency,
        make::from_recording,
        replay::{Mode, Options, Prepared, Report},
    },
    std::{
        collections::{BTreeMap, HashMap, HashSet},
        fs,
        path::Path,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    },
};

fn options(dir: &TempDir, mode: Mode) -> Options {
    Options {
        dir: dir.path().to_path_buf(),
        recording: ID,
        start: dir.path().join("start"),
        socket: dir.path().join(SOCKET_NAME),
        mode,
        ring_bytes: None,
        leniency: Leniency::default(),
        table: Some(dir.path().join("table.csv")),
        unanswered: Some(dir.path().join("unanswered")),
        linger: Duration::from_millis(1_500),
        exit: Arc::new(AtomicBool::new(false)),
    }
}

/// The recorder, writing to `out`, with the keys of the story to read.
fn recorder(out: &TempDir, owners: &[Key], accounts: &[Key]) -> RunnerArgs {
    let list = |keys: &[Key]| keys.iter().map(hex).collect::<Vec<_>>();
    let keys_file = out.path().join("keys");
    fs::write(&keys_file, list(&keys()).join("\n")).unwrap();
    let settings = out.path().join("settings");
    let text = format!(
        "owners={}\naccounts={}\nkeys_file={}\ndir={}\n{}",
        list(owners).join(","),
        list(accounts).join(","),
        keys_file.display(),
        out.path().display(),
        "max_bytes=100000000\nmin_free_bytes=1000\nbuffer_bytes=268435456\nstats_secs=0\n"
    );
    fs::write(&settings, text).unwrap();
    let mut args = RunnerArgs::placeholder(
        "park:100,after:50",
        &[format!("settings={}", settings.display())],
    );
    args.module = placeholder_so().with_file_name("libmev_feed_recorder.so");
    args
}

/// Plays `options` to a runner with `args`. Returns the report and the
/// runner's log.
fn play(options: Options, args: &RunnerArgs) -> (Result<Report, String>, Vec<String>) {
    let (socket, exit) = (options.socket.clone(), Arc::clone(&options.exit));
    let prepared = Prepared::new(options).unwrap();
    let replay = std::thread::spawn(move || prepared.run(|line| eprintln!("[replay] {line}")));
    wait_until(None, "the socket", || socket.exists());
    let mut runner = Runner::spawn(&socket, args);
    let begin = Instant::now();
    while !replay.is_finished() {
        if runner.try_exit().is_some() || begin.elapsed() > Duration::from_secs(40) {
            exit.store(true, Ordering::Relaxed);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let report = replay.join().unwrap();
    if runner.try_exit().is_none() {
        runner.signal(libc::SIGTERM);
    }
    let _ = runner.wait_status();
    if let Ok(report) = &report {
        eprintln!("{report}");
    }
    (report, runner.lines())
}

struct Second {
    /// By ring: kind and payload without its `publish_ns`.
    records: BTreeMap<u32, Vec<(u16, Vec<u8>)>>,
    lost: BTreeMap<u32, u64>,
    /// `publish_ns` of every record, by ring and sequence.
    stamps: HashMap<(u32, u64), u64>,
}

fn read(dir: &Path) -> Second {
    let (id, _) = recordings(dir).unwrap().pop_first().unwrap();
    let mut reader = Reader::open(dir, id).unwrap();
    let mut second = Second {
        records: BTreeMap::new(),
        lost: BTreeMap::new(),
        stamps: HashMap::new(),
    };
    while let Some(entry) = reader.next_entry().unwrap() {
        if entry.head.entry_type != ENTRY_RECORD || entry.head.kind == KIND_CAUGHT_UP {
            continue;
        }
        if let Ok(FeedItem::Known {
            record: FeedRecord::Loss(loss),
            ..
        }) = FeedRecord::parse(entry.head.kind, entry.payload)
        {
            assert_eq!(entry.head.kind, KIND_LOSS);
            *second.lost.entry(loss.ring_id).or_insert(0) += loss.lost;
            continue;
        }
        let (stamp, rest) = entry.payload.split_first_chunk().unwrap();
        second.stamps.insert(
            (entry.head.ring, entry.head.seq),
            u64::from_le_bytes(*stamp),
        );
        second
            .records
            .entry(entry.head.ring)
            .or_default()
            .push((entry.head.kind, rest.to_vec()));
    }
    second
}

fn is_played(kind: u16) -> bool {
    matches!(kind, KIND_TX_COMMIT | KIND_ACCOUNT_WRITE | KIND_BANK_EVENT)
}

/// What a replay that starts at `start` has to give of `chain`.
fn expected(chain: &Chain, start: Bank) -> BTreeMap<u32, Vec<(u16, Vec<u8>)>> {
    let mut played = HashSet::from([start]);
    let mut out = BTreeMap::<u32, Vec<_>>::new();
    for record in &chain.published {
        if !is_played(record.kind) {
            continue;
        }
        let FeedItem::Known { record: parsed, .. } =
            FeedRecord::parse(record.kind, &record.payload).unwrap()
        else {
            panic!("{record:?}");
        };
        let bank = (parsed.prefix().slot, parsed.prefix().bank_id);
        if let FeedRecord::BankEvent(event) = &parsed
            && event.kind() == Some(BankEventKind::Created)
            && played.contains(&(event.parent_slot, event.parent_bank_id))
        {
            played.insert(bank);
        }
        if bank != start && played.contains(&bank) {
            out.entry(record.ring)
                .or_default()
                .push((record.kind, record.payload[8..].to_vec()));
        }
    }
    out
}

fn only_played(second: &Second) -> BTreeMap<u32, Vec<(u16, Vec<u8>)>> {
    let mut records = second.records.clone();
    for records in records.values_mut() {
        records.retain(|(kind, _)| is_played(*kind));
    }
    records.retain(|_, records| !records.is_empty());
    records
}

type Truths = HashMap<Bank, Accounts>;

/// A story that takes some time, its recording and its start file.
fn recorded(dir: &TempDir, seed: u64, slots: u64, slot_ns: u64) -> (Chain, Truths, Bank) {
    let mut truths = Truths::new();
    let mut chain = story(seed, slots, |chain, _| {
        chain.now += slot_ns;
        for (bank, truth) in &chain.banks {
            truths.insert(*bank, truth.accounts.clone());
        }
    });
    chain.write(dir.path());
    let made = from_recording(dir.path(), ID, 0, &dir.path().join("start")).unwrap();
    (chain, truths, made.bank)
}

/// Every account in the replies of the second recording, against what it
/// was in the bank that the reply names.
fn check_replies(second: &Second, truths: &Truths) -> usize {
    let mut checked = 0;
    for (kind, rest) in second.records.values().flatten() {
        let payload = [&[0; 8][..], rest].concat();
        let Ok(FeedItem::Known {
            record: FeedRecord::QueryReply(reply),
            ..
        }) = FeedRecord::parse(*kind, &payload)
        else {
            continue;
        };
        assert!(
            reply.fixed.frozen() && !reply.fixed.aborted(),
            "{:?}",
            reply.fixed
        );
        let truth = &truths[&(reply.fixed.prefix.slot, reply.fixed.prefix.bank_id)];
        for account in reply.accounts() {
            match truth.get(&account.fixed.pubkey) {
                None => assert!(account.fixed.missing()),
                Some(expected) => {
                    assert_eq!(account.fixed.owner, expected.owner);
                    assert_eq!(account.fixed.lamports, expected.lamports);
                    assert_eq!(account.data(), expected.data);
                }
            }
            checked += 1;
        }
    }
    checked
}

/// The round trip at the original distances: the same records on the same
/// rings in the same order, the truth to every question, and a second
/// recording that can be replayed itself.
#[test]
fn a_replay_is_recorded_as_it_was_recorded_first() {
    let dir = TempDir::new("replay");
    let again = TempDir::new("again");
    let (chain, truths, start) = recorded(&dir, 11, 80, 25_000_000);
    let mut options = options(&dir, Mode::Original);
    // The story has no account under the subscribed key and never read it.
    options.leniency.missing = true;
    let (report, _) = play(options, &recorder(&again, &[OWNER], &[WATCHED]));
    let report = report.unwrap();
    assert_eq!(report.stopped, None);
    assert_eq!(report.assumed_missing, 1);
    // The recorder reads in the start bank, where all is exact.
    assert_eq!((report.stale, report.still_missing), (0, 0));
    assert_eq!((report.start, report.root), (start, chain.root));
    assert_eq!((report.lost_here, report.lost_as_recorded), (0, 0));
    assert_eq!((report.unreadable, report.unanswered.len()), (0, 0));
    // The time it took is the recording's.
    let off = report.took.abs_diff(report.recorded);
    assert!(report.recorded > Duration::from_secs(1), "{report}");
    assert!(off < Duration::from_millis(200), "{report}");

    let second = read(again.path());
    assert!(only_played(&second) == expected(&chain, start));
    assert!(second.lost.is_empty());
    assert_eq!(check_replies(&second, &truths), keys().len() + 1);

    // The table leads from each record of the module's feed to the first
    // recording.
    let originals: HashMap<(u32, u64), &Published> = chain
        .published
        .iter()
        .map(|record| ((record.ring, record.seq), record))
        .collect();
    let table = fs::read_to_string(dir.path().join("table.csv")).unwrap();
    let mut rows = 0;
    for line in table.lines().skip(1) {
        let row: Vec<u64> = line
            .split(',')
            .map(|field| field.parse().unwrap())
            .collect();
        let ring = u32::try_from(row[0]).unwrap();
        assert!(second.stamps.contains_key(&(ring, row[1])), "{line}");
        let original = originals[&(ring, row[2])];
        assert_eq!(original.payload[..8], row[3].to_le_bytes(), "{line}");
        rows += 1;
    }
    assert_eq!(rows, report.records);

    let (id, _) = recordings(again.path()).unwrap().pop_first().unwrap();
    let next = again.path().join("next-start");
    let made = from_recording(again.path(), id, 0, &next).unwrap();
    // The recorder can be done with its keys before the root moves on.
    assert!(made.bank.0 >= start.0);
    assert!(made.accounts > 0);
}

/// As fast as it goes, through rings that are full all the time: nothing
/// is lost but what was lost in the recording, and that on its ring.
#[test]
fn a_fast_replay_loses_what_was_lost_and_nothing_else() {
    let dir = TempDir::new("replay");
    let again = TempDir::new("again");
    let mut random = Random(99);
    let mut chain = story(4, 1_500, |chain, bank| {
        let next = chain.create(bank.0 + 100_000, bank);
        match random.below(40) {
            0 => chain.lose(POOL_A, 1 + random.below(5)),
            1 => chain.lose(STORES, 2),
            2 => chain.lose_in_recorder(POOL_B, 3),
            3 => chain.lose(K, 1),
            _ => {}
        }
        for _ in 0..4 {
            let big = account(1, &vec![7; 2_000]);
            chain.commit(next, POOL_A, &[(key(1), big.clone())]);
            chain.standalone(next, key(2), &big);
            chain.commit(next, POOL_B, &[(key(3), big)]);
        }
    });
    chain.write(dir.path());
    let start = from_recording(dir.path(), ID, 0, &dir.path().join("start"))
        .unwrap()
        .bank;
    let mut options = options(&dir, Mode::Fast);
    // 5 MB on each ring, and room for a tenth of it.
    options.ring_bytes = Some(512 << 10);
    // The recorder takes all of it, but a build without optimisation needs a
    // while to write it.
    options.linger = Duration::from_secs(10);
    let (report, _) = play(options, &recorder(&again, &[OWNER], &[WATCHED]));
    let report = report.unwrap();
    assert_eq!(report.stopped, None, "{report}");
    assert_eq!(report.lost_here, 0);
    let second = read(again.path());
    assert!(only_played(&second) == expected(&chain, start));
    assert_eq!(second.lost.values().sum::<u64>(), report.lost_as_recorded);
    assert!(report.lost_as_recorded > 20, "{report}");
    assert!(
        second
            .lost
            .keys()
            .all(|ring| [STORES, POOL_A, POOL_B].contains(ring))
    );
}

/// The module of this repository finds nothing wrong with the order and
/// gets to trust its accounts.
#[test]
fn the_placeholder_settles_in_both_modes() {
    for mode in [Mode::Original, Mode::Fast] {
        let dir = TempDir::new("replay");
        let (_, _, _) = recorded(&dir, 21, 120, 20_000_000);
        let args = RunnerArgs::placeholder(
            "park:100,after:50",
            &[
                format!("owners={}", hex(&OWNER)),
                format!("accounts={}", hex(&WATCHED)),
                "stats_secs=1".to_string(),
            ],
        );
        let mut options = options(&dir, mode);
        // The recording does not have this key, and that is said.
        options.leniency.missing = true;
        options.leniency.still_missing = true;
        let (report, lines) = play(options, &args);
        let report = report.unwrap();
        assert_eq!(report.stopped, None);
        assert!(report.assumed_missing > 0);
        let last = lines
            .iter()
            .rfind(|line| line.contains("placeholder: final "))
            .unwrap();
        for field in [" loss_events=0", " commit_seq_regressions=0"] {
            assert!(last.contains(field), "{last}");
        }
        assert!(
            lines
                .iter()
                .any(|line| line.contains("placeholder: state trusted=1 ")),
            "{mode:?}"
        );
    }
}

/// Keys the recording does not have end the reply, and are listed.
#[test]
fn a_key_that_is_not_known_is_not_called_missing() {
    let dir = TempDir::new("replay");
    let (_, _, _) = recorded(&dir, 31, 60, 20_000_000);
    let args = RunnerArgs::placeholder(
        "park:100,after:50",
        &[
            format!("owners={}", hex(&OWNER)),
            format!("accounts={}", hex(&WATCHED)),
        ],
    );
    let (report, _) = play(options(&dir, Mode::Original), &args);
    let report = report.unwrap();
    assert!(report.unanswered.contains(&WATCHED), "{report}");
    let listed = fs::read_to_string(dir.path().join("unanswered")).unwrap();
    assert!(listed.lines().any(|line| line == hex(&WATCHED)), "{listed}");
}

/// Accounts of the story's keys that are missing can have been created by
/// another program. Without being told to take them as missing the replay
/// lists them.
#[test]
fn a_missing_key_is_not_called_missing_for_ever() {
    let dir = TempDir::new("replay");
    let (_, truths, _) = recorded(&dir, 11, 80, 25_000_000);
    let start = dir.path().join("start");
    fs::remove_file(&start).unwrap();
    let made = from_recording(dir.path(), ID, 150, &start).unwrap();
    // Besides the payer some keys that were closed before this bank.
    assert!(made.stale > 1, "{made:?}");
    for still_missing in [false, true] {
        let mut options = options(&dir, Mode::Original);
        options.leniency.missing = true;
        options.leniency.still_missing = still_missing;
        let again = TempDir::new("again");
        let (report, _) = play(options, &recorder(&again, &[OWNER], &[WATCHED]));
        let report = report.unwrap();
        assert_eq!((report.stopped.as_deref(), report.stale), (None, 0));
        assert_eq!(report.still_missing > 0, still_missing, "{report}");
        assert_eq!(report.unanswered.is_empty(), still_missing, "{report}");
        assert!(report.unanswered.iter().all(|key| keys().contains(key)));
        if still_missing {
            let checked = check_replies(&read(again.path()), &truths);
            assert!(checked > keys().len(), "{checked}");
        }
    }
}

/// A loss that belongs to no ring, and a subscription that was not
/// recorded, end the replay and say why.
#[test]
fn what_cannot_be_replayed_stops_it_with_a_reason() {
    let dir = TempDir::new("replay");
    let mut slot = 0;
    let mut chain = story(41, 60, |chain, _| {
        slot += 1;
        if slot == 40 {
            chain.runner_loss(u32::MAX, LossCauseCode::NoRing, 2);
        }
    });
    chain.write(dir.path());
    from_recording(dir.path(), ID, 0, &dir.path().join("start")).unwrap();
    let again = TempDir::new("again");
    let (report, _) = play(
        options(&dir, Mode::Fast),
        &recorder(&again, &[OWNER], &[WATCHED]),
    );
    let stopped = report.unwrap().stopped.unwrap();
    assert!(stopped.contains("outside of its rings"), "{stopped}");

    let wider = TempDir::new("wider");
    let (report, _) = play(
        options(&dir, Mode::Fast),
        &recorder(&wider, &[OWNER, OTHER], &[WATCHED]),
    );
    let stopped = report.unwrap().stopped.unwrap();
    assert!(
        stopped.contains("what was not recorded: 1 owner"),
        "{stopped}"
    );
}

/// Every root of a recording with forks can be the start, also one with a
/// fork beside it, whose records go on among those that are played.
#[test]
fn every_root_can_be_the_start() {
    let dir = TempDir::new("replay");
    let mut chain = story(11, 30, |_, _| ());
    chain.write(dir.path());
    let created: Vec<(Bank, Bank)> = chain
        .published
        .iter()
        .filter_map(
            |record| match FeedRecord::parse(record.kind, &record.payload) {
                Ok(FeedItem::Known {
                    record: FeedRecord::BankEvent(event),
                    ..
                }) if event.kind() == Some(BankEventKind::Created) => Some((
                    (event.prefix.slot, event.prefix.bank_id),
                    (event.parent_slot, event.parent_bank_id),
                )),
                _ => None,
            },
        )
        .collect();
    let (mut starts, mut beside) = (HashSet::new(), 0);
    for from in (101..152).step_by(2) {
        let start = dir.path().join("start");
        let _ = fs::remove_file(&start);
        let Ok(made) = from_recording(dir.path(), ID, from, &start) else {
            break;
        };
        if !starts.insert(made.bank) {
            continue;
        }
        let first = created
            .iter()
            .position(|(_, parent)| *parent == made.bank)
            .unwrap();
        let fork = created[..first]
            .iter()
            .any(|(bank, _)| bank.0 > made.bank.0);
        beside += u32::from(fork);
        let mut options = options(&dir, Mode::Fast);
        options.leniency.missing = true;
        options.linger = Duration::from_millis(500);
        let again = TempDir::new("again");
        let (report, _) = play(options, &recorder(&again, &[OWNER], &[WATCHED]));
        let report = report.unwrap();
        assert_eq!(report.stopped, None, "{:?}, a fork: {fork}", made.bank);
        assert_eq!((report.start, report.root), (made.bank, chain.root));
        assert!(only_played(&read(again.path())) == expected(&chain, made.bank));
    }
    assert!(starts.len() > 12 && beside > 3, "{starts:?} {beside}");
}
