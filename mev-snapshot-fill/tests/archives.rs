//! The reader against archives that the validator's own code makes: a bank
//! of the runtime, its accounts-db and its snapshot writer.
#![allow(clippy::arithmetic_side_effects)]

mod common;

use {
    agave_snapshots::{ArchiveFormat, ZstdConfig},
    common::{Chain, HARD_FORK, account, closed},
    mev_pool_cache::fill::{
        Filter, REQUEST_NAME, Request, SLOT_HASHES, Term, parse_slot_hashes, write_request,
    },
    mev_snapshot_fill::{
        Error, Problem,
        archive::{Archive, Record, Scanned, Visit},
        collect::{Archives, Collected, Options, Wanted, collect},
        key_text,
        pace::Pace,
    },
    solana_account::ReadableAccount,
    solana_pubkey::Pubkey,
    std::{
        collections::{BTreeMap, HashSet},
        fs,
        io::{Read, Write},
        path::{Path, PathBuf},
        time::{Duration, Instant},
    },
};

fn filter(owners: &[Pubkey]) -> Wanted {
    let terms = owners
        .iter()
        .map(|owner| Term::owner(owner.to_bytes()))
        .collect();
    Wanted {
        filter: Filter { terms },
        keys: HashSet::new(),
    }
}

fn read_with(
    full: Option<&Path>,
    incremental: Option<&Path>,
    wanted: &Wanted,
    options: &Options,
) -> Result<Collected, Error> {
    let full = full.map(Archive::open).transpose()?;
    let incremental = incremental.map(Archive::open).transpose()?;
    let archives = Archives::new(full, incremental)?;
    collect(&archives, wanted, options, &mut Pace::new(None))
}

fn read(full: Option<&Path>, incremental: Option<&Path>, owners: &[Pubkey]) -> Collected {
    read_with(full, incremental, &filter(owners), &Options::default()).unwrap()
}

fn as_truth(found: &Collected) -> BTreeMap<[u8; 32], (Pubkey, u64, Vec<u8>)> {
    found
        .accounts
        .iter()
        .map(|(key, account)| {
            let owner = Pubkey::new_from_array(account.owner);
            (*key, (owner, account.lamports, account.data.clone()))
        })
        .collect()
}

fn problem(path: &Path) -> Problem {
    read_with(
        Some(path),
        None,
        &filter(&[Pubkey::default()]),
        &Options::default(),
    )
    .expect_err("not refused")
    .problem
}

fn unpack(path: &Path) -> Vec<u8> {
    zstd::stream::decode_all(fs::File::open(path).unwrap()).unwrap()
}

/// `bytes` as an archive with the name of `like`, in a directory of its own.
fn archive_of(dir: &Path, like: &Path, bytes: &[u8]) -> PathBuf {
    let dir = dir.join(format!("made-{}", Pubkey::new_unique()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join(like.file_name().unwrap());
    fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn a_full_archive_alone_gives_what_the_bank_has() {
    for format in [
        ArchiveFormat::TarZstd {
            config: ZstdConfig::default(),
        },
        ArchiveFormat::TarLz4,
    ] {
        let owners = [Pubkey::new_unique(), Pubkey::new_unique()];
        let other = Pubkey::new_unique();
        let mut chain = Chain::new(format);
        let keys: Vec<Pubkey> = (0..40).map(|_| Pubkey::new_unique()).collect();
        let writes: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                let owner = [&owners[0], &owners[1], &other][i % 3];
                (*key, account(owner, 1 + i as u64, &vec![i as u8; i * 37]))
            })
            .collect();
        chain.next(&writes);
        // Rewritten, closed, and given to another owner later on.
        chain.next(&[
            (keys[0], account(&owners[0], 77, b"newer")),
            (keys[1], closed()),
            (keys[3], account(&other, 5, b"given away")),
            (keys[2], account(&owners[1], 5, b"taken in")),
        ]);
        let path = chain.full();
        let found = read(Some(&path), None, &owners);
        assert_eq!(as_truth(&found), chain.truth(&owners));
        assert_eq!(found.accounts.len(), 26);
        assert_eq!((found.slot, found.since), (2, None));

        let scanned = &found.scanned[0];
        assert_eq!(scanned.bank.slot, 2);
        assert_eq!(scanned.bank.parent_slot, 1);
        assert_eq!(scanned.bank.hash, chain.bank.hash().to_bytes());
        assert_eq!(
            scanned.bank.parent_hash,
            chain.bank.parent_hash().to_bytes()
        );
        assert_eq!(scanned.bank.hard_forks, [(HARD_FORK, 1)]);
        assert_eq!(
            scanned.bank.genesis_creation_time,
            chain.bank.genesis_creation_time()
        );
        assert_eq!(scanned.file_bytes, fs::metadata(&path).unwrap().len());
    }
}

/// Every record of the archive is one the accounts-db would see: same key,
/// same place, same length.
#[test]
fn the_record_layout_is_that_of_the_accounts_db() {
    assert_eq!(
        mev_snapshot_fill::archive::RECORD_HEADER_BYTES,
        solana_accounts_db::append_vec::STORE_META_OVERHEAD
    );
}

#[test]
fn between_the_archives_the_newer_record_counts() {
    let owner = Pubkey::new_unique();
    let other = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    let [kept, rewritten, shut, given, reopened, made] =
        std::array::from_fn(|_| Pubkey::new_unique());
    chain.next(&[
        (kept, account(&owner, 1, b"kept")),
        (rewritten, account(&owner, 1, b"old")),
        (shut, account(&owner, 1, b"to be closed")),
        (given, account(&owner, 1, b"to be given away")),
        (reopened, account(&owner, 1, b"to be closed and made again")),
    ]);
    let full = chain.full();
    chain.next(&[(reopened, closed())]);
    chain.next(&[
        (rewritten, account(&owner, 2, b"new")),
        (shut, closed()),
        (given, account(&other, 2, b"to be given away")),
        (reopened, account(&owner, 3, b"again")),
        (made, account(&owner, 4, b"made")),
    ]);
    let incremental = chain.incremental(1);

    let old = read(Some(&full), None, &[owner]);
    assert_eq!(old.accounts.len(), 5);
    assert_eq!(old.accounts[&rewritten.to_bytes()].data, b"old");

    let both = read(Some(&full), Some(&incremental), &[owner]);
    assert_eq!(as_truth(&both), chain.truth(&[owner]));
    assert_eq!(both.accounts.len(), 4);
    assert_eq!(both.accounts[&rewritten.to_bytes()].data, b"new");
    assert_eq!(both.accounts[&reopened.to_bytes()].data, b"again");
    assert!(!both.accounts.contains_key(&shut.to_bytes()));
    assert!(!both.accounts.contains_key(&given.to_bytes()));
    assert_eq!((both.slot, both.since, both.gone), (3, None, 2));

    // The incremental one alone has what changed, and says since when.
    let late = read(None, Some(&incremental), &[owner]);
    assert_eq!(late.accounts.len(), 3);
    assert_eq!((late.slot, late.since), (3, Some(1)));
}

#[test]
fn an_account_is_also_found_by_its_key() {
    let mut chain = Chain::zstd();
    chain.next(&[]);
    chain.next(&[]);
    let wanted = Wanted {
        filter: Filter::default(),
        keys: [SLOT_HASHES].into(),
    };
    let found = read_with(Some(&chain.full()), None, &wanted, &Options::default()).unwrap();
    let account = &found.accounts[&SLOT_HASHES];
    let truth = chain
        .bank
        .get_account(&Pubkey::new_from_array(SLOT_HASHES))
        .unwrap();
    assert_eq!(account.data, truth.data());
    // Slot and bank hash, the newest first: the parent's.
    let pairs = parse_slot_hashes(&account.data).unwrap();
    assert_eq!(pairs.len(), 2);
    assert_eq!(pairs[0], (1, found.scanned[0].bank.parent_hash));
}

#[test]
fn archives_that_do_not_belong_together_are_refused() {
    let owner = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
    let full_1 = chain.full();
    chain.next(&[]);
    let full_2 = chain.full();
    chain.next(&[]);
    let incremental = chain.incremental(1);
    let refused = |full: Option<&Path>, incremental: Option<&Path>, least_slot| {
        let options = Options {
            least_slot,
            ..Options::default()
        };
        read_with(full, incremental, &filter(&[owner]), &options)
            .map(|_| ())
            .map_err(|error| error.problem)
    };
    assert!(matches!(
        refused(Some(&full_2), Some(&incremental), 0),
        Err(Problem::Base { full: 2, base: 1 })
    ));
    assert!(matches!(
        refused(Some(&incremental), None, 0),
        Err(Problem::Kind)
    ));
    assert!(matches!(
        refused(Some(&full_1), Some(&full_2), 0),
        Err(Problem::Kind)
    ));
    // The slot of the newest one counts.
    assert!(refused(Some(&full_1), Some(&incremental), 3).is_ok());
    assert!(matches!(
        refused(Some(&full_1), Some(&incremental), 4),
        Err(Problem::BelowSlot { slot: 3, least: 4 })
    ));
    assert!(matches!(
        refused(Some(&full_1), None, 2),
        Err(Problem::BelowSlot { slot: 1, least: 2 })
    ));
}

#[test]
fn a_cut_file_is_never_taken_as_whole() {
    let owner = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    let writes: Vec<_> = (0..60_u8)
        .map(|i| (Pubkey::new_unique(), account(&owner, 1, &[i; 900])))
        .collect();
    chain.next(&writes);
    let path = chain.full();
    let whole = fs::read(&path).unwrap();
    let dir = chain.dir.path();
    for part in 0..64 {
        let cut = whole.len() * part / 64;
        let found = problem(&archive_of(dir, &path, &whole[..cut]));
        assert!(matches!(found, Problem::Truncated(_)), "{cut}: {found}");
    }
    let found = problem(&archive_of(dir, &path, &whole[..whole.len() - 1]));
    assert!(matches!(found, Problem::Truncated(_)), "{found}");

    // Cut between two zstd frames, as the validator writes them: the
    // decompressor sees nothing wrong with that. At every block of the tar.
    let tar = unpack(&path);
    let end = tar.len() - 1024;
    assert!(tar[end..].iter().all(|byte| *byte == 0));
    let frame = |bytes: &[u8]| zstd::bulk::compress(bytes, 1).unwrap();
    let two = [frame(&tar[..4096]), frame(&tar[4096..])].concat();
    let good = archive_of(dir, &path, &two);
    assert_eq!(read(Some(&good), None, &[owner]).accounts.len(), 60);
    for cut in (512..tar.len()).step_by(512) {
        let found = problem(&archive_of(dir, &path, &frame(&tar[..cut])));
        assert!(matches!(found, Problem::Truncated(_)), "{cut}: {found}");
    }
}

#[test]
fn the_lz4_form_shows_a_cut_as_well() {
    let mut chain = Chain::new(ArchiveFormat::TarLz4);
    chain.next(&[]);
    let path = chain.full();
    let whole = fs::read(&path).unwrap();
    for part in 0..64 {
        let cut = whole.len() * part / 64;
        let found = problem(&archive_of(chain.dir.path(), &path, &whole[..cut]));
        assert!(
            matches!(found, Problem::Truncated(_) | Problem::Damaged(_)),
            "{cut}: {found}"
        );
    }
}

#[test]
fn a_file_of_another_kind_is_refused() {
    let mut chain = Chain::zstd();
    chain.next(&[]);
    let path = chain.full();
    let dir = chain.dir.path();
    let tar = unpack(&path);
    let frame = |bytes: &[u8]| zstd::bulk::compress(bytes, 1).unwrap();
    for content in [&b"some text, not an archive"[..], &tar] {
        let found = problem(&archive_of(dir, &path, content));
        assert!(matches!(found, Problem::Foreign), "{found}");
    }
    // Right compression, wrong content: no tar, and a tar of other files.
    let found = problem(&archive_of(dir, &path, &frame(&[7; 5000])));
    assert!(matches!(found, Problem::Damaged(_)), "{found}");
    let mut other = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(3);
    header.set_cksum();
    other
        .append_data(&mut header, "etc/passwd", &b"abc"[..])
        .unwrap();
    let found = problem(&archive_of(
        dir,
        &path,
        &frame(&other.into_inner().unwrap()),
    ));
    assert!(matches!(found, Problem::Damaged(_)), "{found}");
    let found = problem(&archive_of(dir, &path, &frame(&[0; 1024])));
    assert!(matches!(found, Problem::Damaged(_)), "{found}");

    // Renamed: the bank inside is of another slot.
    let name = path.file_name().unwrap().to_str().unwrap();
    let renamed = dir.join(name.replace("snapshot-1-", "snapshot-2-"));
    fs::copy(&path, &renamed).unwrap();
    let found = problem(&renamed);
    assert!(matches!(found, Problem::Damaged(_)), "{found}");
    // Renamed inside as well: the bank still says which slot it is of.
    let mut list = entries(&tar);
    for (header, _) in &mut list {
        if header.path().unwrap().to_str() == Some("snapshots/1/1") {
            header.set_path("snapshots/2/2").unwrap();
        }
    }
    fs::write(&renamed, tar_of(&list)).unwrap();
    let found = problem(&renamed);
    assert!(matches!(found, Problem::Damaged(_)), "{found}");
    // A directory with the right name.
    let directory = dir.join(name.replace("snapshot-1-", "snapshot-3-"));
    fs::create_dir(&directory).unwrap();
    assert!(matches!(problem(&directory), Problem::NotAFile));
}

#[test]
fn an_entry_that_is_no_file_is_refused_before_it_is_read() {
    let mut chain = Chain::zstd();
    chain.next(&[]);
    let path = chain.full();
    let good = entries(&unpack(&path));
    for kind in [
        tar::EntryType::GNULongName,
        tar::EntryType::GNULongLink,
        tar::EntryType::GNUSparse,
        tar::EntryType::XHeader,
        tar::EntryType::XGlobalHeader,
        tar::EntryType::Symlink,
        tar::EntryType::Link,
        tar::EntryType::Fifo,
    ] {
        let mut list = good.clone();
        let mut header = list[0].0.clone();
        header.set_entry_type(kind);
        // What it would be taken for, were its type not looked at.
        header.set_path("accounts/1.77").unwrap();
        list.push((header, Vec::new()));
        let to = chain.dir.path().join(path.file_name().unwrap());
        fs::write(&to, tar_of(&list)).unwrap();
        let found = problem(&to);
        assert!(
            found.to_string().contains("neither a file nor a directory"),
            "{kind:?}: {found}"
        );
    }
    // A version that is longer than one is not read.
    let mut list = good;
    for (header, content) in &mut list {
        if header.path().unwrap().to_str() == Some("version") {
            content.resize(65, b' ');
        }
    }
    let to = chain.dir.path().join(path.file_name().unwrap());
    fs::write(&to, tar_of(&list)).unwrap();
    assert!(matches!(problem(&to), Problem::Damaged(_)));
}

#[test]
fn a_base_of_another_ledger_is_refused_before_it_is_read() {
    let (mut chain, mut other) = (Chain::zstd(), Chain::zstd());
    chain.next(&[]);
    other.next(&[(
        Pubkey::new_unique(),
        account(&Pubkey::new_unique(), 1, b"x"),
    )]);
    let (own, foreign) = (chain.full(), other.full());
    chain.next(&[]);
    let incremental = chain.incremental(1);
    // Cut far behind the bank: a read of it would end in another error.
    let cut = |path: &Path| {
        let tar = unpack(path);
        let frames: Vec<u8> = tar[..tar.len() - 3000]
            .chunks(4096)
            .flat_map(|part| zstd::bulk::compress(part, 1).unwrap())
            .collect();
        archive_of(chain.dir.path(), path, &frames)
    };
    let refused = |full: &Path| {
        read_with(
            Some(full),
            Some(&incremental),
            &filter(&[]),
            &Options::default(),
        )
        .unwrap_err()
    };
    let wrong = cut(&foreign);
    let error = refused(&wrong);
    // It names both, and the bank was found in both.
    assert_eq!(error.path, incremental);
    assert!(
        matches!(&error.problem, Problem::Ledger { full } if *full == wrong),
        "{error}"
    );
    let error = refused(&cut(&own));
    assert!(matches!(error.problem, Problem::Truncated(_)), "{error}");

    // With the bank behind the accounts it shows only at the end.
    let mut list = entries(&unpack(&foreign));
    list.sort_by_key(|(header, _)| !header.path().unwrap().starts_with("accounts"));
    let turned = archive_of(chain.dir.path(), &foreign, &tar_of(&list));
    assert_eq!(
        Archive::open(&turned)
            .unwrap()
            .bank_in_front(&mut Pace::new(None)),
        None
    );
    let error = refused(&turned);
    assert!(matches!(error.problem, Problem::Ledger { .. }), "{error}");
}

/// What stands before the bank is read at the rate that was set, and no
/// further than the caller wants.
#[test]
fn the_look_at_the_bank_keeps_to_the_rate() {
    let mut chain = Chain::zstd();
    chain.next(&[]);
    let mut list = entries(&unpack(&chain.full()));
    let mut random = vec![0; 4 << 20];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut random)
        .unwrap();
    let (_, status) = list
        .iter_mut()
        .find(|(header, _)| header.path().unwrap().ends_with("status_cache"))
        .unwrap();
    *status = random;
    // In front of the bank.
    list.sort_by_key(|(header, _)| !header.path().unwrap().ends_with("status_cache"));
    let archive = archive_of(chain.dir.path(), &chain.full(), &tar_of(&list));
    let archive = Archive::open(&archive).unwrap();
    let start = Instant::now();
    let rate = 8 << 20;
    assert!(archive.bank_in_front(&mut Pace::new(Some(rate))).is_some());
    assert!(start.elapsed() > Duration::from_millis(250));
    let mut ended = Pace::new(None).until(|| true);
    assert_eq!(archive.bank_in_front(&mut ended), None);
}

/// The entries of a tar, as they are.
fn entries(tar: &[u8]) -> Vec<(tar::Header, Vec<u8>)> {
    tar::Archive::new(tar)
        .entries()
        .unwrap()
        .map(|entry| {
            let mut entry = entry.unwrap();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            (entry.header().clone(), data)
        })
        .collect()
}

fn tar_of(entries: &[(tar::Header, Vec<u8>)]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (header, data) in entries {
        let mut header = header.clone();
        header.set_size(data.len() as u64);
        header.set_cksum();
        tar.append(&header, &data[..]).unwrap();
    }
    zstd::bulk::compress(&tar.into_inner().unwrap(), 1).unwrap()
}

/// Inside one archive. The validator's writer leaves replaced records out
/// as a rule, so this takes one apart and adds a storage.
#[test]
fn inside_an_archive_the_highest_slot_wins_in_any_order() {
    let owner = Pubkey::new_unique();
    let [shut, rewritten, stays] = std::array::from_fn(|_| Pubkey::new_unique());
    let mut chain = Chain::zstd();
    chain.next(&[
        (shut, account(&owner, 1, b"open")),
        (rewritten, account(&owner, 1, b"old")),
        (stays, account(&owner, 1, b"stays")),
    ]);
    chain.next(&[]);
    chain.next(&[(shut, closed()), (rewritten, account(&owner, 2, b"new"))]);
    // Two archives of the same chain give the storages of slot 1 with and
    // without the old records.
    let with_old = {
        let mut early = Chain::zstd();
        early.next(&[
            (shut, account(&owner, 1, b"open")),
            (rewritten, account(&owner, 1, b"old")),
            (stays, account(&owner, 1, b"stays")),
        ]);
        entries(&unpack(&early.full()))
    };
    let path = chain.full();
    let dir = chain.dir.path().to_path_buf();
    let is_storage = |header: &tar::Header, slot: &str| {
        let path = header.path().unwrap().to_str().unwrap().to_owned();
        path.starts_with(&format!("accounts/{slot}."))
    };
    let mut list = entries(&unpack(&path));
    list.retain(|(header, _)| !is_storage(header, "1"));
    let old = with_old
        .into_iter()
        .find(|(header, _)| is_storage(header, "1"))
        .unwrap();
    // The close, as a record of its own in the storage of slot 3, whether
    // or not the writer still had it.
    let newest = list
        .iter_mut()
        .find(|(header, _)| is_storage(header, "3"))
        .unwrap();
    let mut close = vec![0; 136];
    close[16..48].copy_from_slice(shut.as_ref());
    newest.1.extend_from_slice(&close);

    let first_storage = list
        .iter()
        .position(|(header, _)| {
            let path = header.path().unwrap();
            path.starts_with("accounts") && !header.entry_type().is_dir()
        })
        .unwrap();
    let mut old_first = list.clone();
    old_first.insert(first_storage, old.clone());
    let mut old_last = list;
    old_last.push(old);

    let found = read(
        Some(&archive_of(&dir, &path, &tar_of(&old_first))),
        None,
        &[owner],
    );
    assert_eq!(found.accounts.len(), 2);
    assert_eq!(found.accounts[&rewritten.to_bytes()].data, b"new");
    assert!(!found.accounts.contains_key(&shut.to_bytes()));

    // The stated limit of one pass: a close that comes before the older
    // record is not known to matter. The entry is too much, none is
    // missing, and the version of a rewritten account is right.
    let found = read(
        Some(&archive_of(&dir, &path, &tar_of(&old_last))),
        None,
        &[owner],
    );
    assert_eq!(found.accounts[&rewritten.to_bytes()].data, b"new");
    assert_eq!(found.accounts[&shut.to_bytes()].data, b"open");
    assert_eq!(found.accounts.len(), 3);

    // Two storages of one slot, and a storage above the archive's slot.
    let mut twice = old_last.clone();
    let mut second = old_last.last().unwrap().clone();
    second.0.set_path("accounts/1.999").unwrap();
    twice.push(second.clone());
    let found = problem(&archive_of(&dir, &path, &tar_of(&twice)));
    assert!(matches!(found, Problem::Damaged(_)), "{found}");
    second.0.set_path("accounts/4.999").unwrap();
    let mut above = old_last;
    above.push(second);
    let found = problem(&archive_of(&dir, &path, &tar_of(&above)));
    assert!(matches!(found, Problem::Damaged(_)), "{found}");
}

#[test]
fn an_open_archive_is_read_after_its_file_is_deleted_and_a_changed_one_is_refused() {
    let owner = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
    let path = chain.full();
    let bytes = fs::read(&path).unwrap();
    let count = |archive: Archive| {
        let archives = Archives::new(Some(archive), None).unwrap();
        collect(
            &archives,
            &filter(&[owner]),
            &Options::default(),
            &mut Pace::new(None),
        )
        .map(|found| found.accounts.len())
        .map_err(|error| error.problem)
    };
    let copy = archive_of(chain.dir.path(), &path, &bytes);
    let archive = Archive::open(&copy).unwrap();
    fs::remove_file(&copy).unwrap();
    assert_eq!(count(archive).unwrap(), 1);

    // One that is still being copied to its final name.
    let copy = archive_of(chain.dir.path(), &path, &bytes[..bytes.len() / 2]);
    let archive = Archive::open(&copy).unwrap();
    let mut file = fs::OpenOptions::new().append(true).open(&copy).unwrap();
    file.write_all(&bytes[bytes.len() / 2..]).unwrap();
    assert!(count(archive).is_err());
    let archive = Archive::open(&copy).unwrap();
    file.write_all(b"more").unwrap();
    let found = count(archive);
    assert!(matches!(found, Err(Problem::Changed)), "{found:?}");
}

#[test]
fn memory_for_what_passes_is_bounded() {
    let owner = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    let writes: Vec<_> = (0..50)
        .map(|_| (Pubkey::new_unique(), account(&owner, 1, &[1; 1000])))
        .collect();
    chain.next(&writes);
    let path = chain.full();
    let with = |max_bytes| {
        let options = Options {
            max_bytes,
            ..Options::default()
        };
        read_with(Some(&path), None, &filter(&[owner]), &options)
    };
    let exactly = 50 * (1000 + mev_snapshot_fill::collect::KEY_BYTES);
    assert_eq!(with(exactly).unwrap().accounts.len(), 50);
    assert!(matches!(
        with(exactly - 1).unwrap_err().problem,
        Problem::Limit { .. }
    ));
}

#[test]
fn the_byte_rate_is_kept() {
    let mut chain = Chain::zstd();
    let mut random = random();
    let data: Vec<u8> = (0..3_000_000).map(|_| random() as u8).collect();
    chain.next(&[(
        Pubkey::new_unique(),
        account(&Pubkey::new_unique(), 1, &data),
    )]);
    let path = chain.full();
    let bytes = fs::metadata(&path).unwrap().len();
    let archive = Archive::open(&path).unwrap();
    let start = Instant::now();
    let mut pace = Pace::new(Some(bytes));
    archive.scan(&mut pace, &mut Nothing).unwrap();
    // One second for the file. The last read, of at most 1 MiB, is not
    // waited for.
    let least = 1.0 - f64::from(1 << 20) / bytes as f64;
    let took = start.elapsed().as_secs_f64();
    assert!(took >= least && least > 0.5, "{took} of {least}");
}

fn random() -> impl FnMut() -> u64 {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    }
}

struct Nothing;

impl Visit for Nothing {
    fn record(&mut self, _record: &Record) -> bool {
        false
    }
    fn data(&mut self, _record: &Record, _data: Vec<u8>) -> Result<(), Problem> {
        Ok(())
    }
}

/// Prints how often damage of a compressed archive passes: one changed bit,
/// or with `KIND` a block of zeros or of random bytes. Not a rule: an archive has no sum over its content.
#[test]
#[ignore = "a measurement"]
fn how_often_random_damage_passes() {
    let owner = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    let rounds: usize = std::env::var("ROUNDS").map_or(20_000, |text| text.parse().unwrap());
    let kind = std::env::var("KIND").unwrap_or_else(|_| "bit".to_owned());
    for _ in 0..20 {
        // Like token accounts: keys and an amount, then mostly zero.
        let writes: Vec<_> = (0..1000_u32)
            .map(|i| {
                let mut data = vec![0; 165];
                data[..32].copy_from_slice(owner.as_ref());
                data[32..64].copy_from_slice(Pubkey::new_unique().as_ref());
                data[64] = i as u8;
                let owner = if i % 4 == 0 { owner } else { Pubkey::default() };
                (Pubkey::new_unique(), account(&owner, 2_039_280, &data))
            })
            .collect();
        chain.next(&writes);
    }
    let path = chain.full();
    let good = fs::read(&path).unwrap();
    let truth = read(Some(&path), None, &[owner]);
    let dir = chain.dir.path().join("damaged");
    fs::create_dir(&dir).unwrap();
    let damaged = dir.join(path.file_name().unwrap());
    let (mut refused, mut same, mut only_content, mut keys_lost) = (0, 0, 0, 0);
    let mut next = random();
    for _ in 0..rounds {
        let mut bytes = good.clone();
        let at = next() as usize % bytes.len();
        match kind.as_str() {
            "bit" => bytes[at] ^= 1 << (next() % 8),
            // A block of the disk or of a transfer.
            "zeros" | "random" => {
                let from = at / 4096 * 4096;
                let to = (from + 4096).min(bytes.len());
                for byte in &mut bytes[from..to] {
                    *byte = if kind == "zeros" { 0 } else { next() as u8 };
                }
            }
            _ => panic!("KIND"),
        }
        fs::write(&damaged, &bytes).unwrap();
        match read_with(Some(&damaged), None, &filter(&[owner]), &Options::default()) {
            Err(_) => refused += 1,
            Ok(found) if found.accounts == truth.accounts => same += 1,
            Ok(found) => {
                let lost = truth
                    .accounts
                    .keys()
                    .any(|key| !found.accounts.contains_key(key));
                if lost {
                    keys_lost += 1
                } else {
                    only_content += 1
                }
            }
        }
    }
    println!(
        "file of {} bytes, {rounds} rounds, damage {kind}: refused {refused}, passed with the \
         same accounts of the filter {same}, with other content {only_content}, with a key of the \
         filter missing {keys_lost}",
        good.len()
    );
}

#[test]
fn a_hash_prints_as_in_the_file_name() {
    let mut chain = Chain::zstd();
    chain.next(&[]);
    let path = chain.full();
    let archive = Archive::open(&path).unwrap();
    let name = path.file_name().unwrap().to_str().unwrap();
    assert_eq!(
        name,
        format!("snapshot-1-{}.tar.zst", key_text(&archive.name().hash))
    );
    let Scanned { storages, .. } = archive.scan(&mut Pace::new(None), &mut Nothing).unwrap();
    assert_eq!(storages, 2);
}

#[test]
fn the_terms_of_a_filter_are_applied_to_the_newest_record() {
    let owner = Pubkey::new_unique();
    let [live, dead, short, died] = std::array::from_fn(|_| Pubkey::new_unique());
    let mut chain = Chain::zstd();
    chain.next(&[
        (live, account(&owner, 1, b"pool1...")),
        (dead, account(&owner, 1, b"pool0...")),
        (short, account(&owner, 1, b"pool1")),
        (died, account(&owner, 1, b"pool1...")),
    ]);
    let full = chain.full();
    chain.next(&[(died, account(&owner, 1, b"pool0..."))]);
    let incremental = chain.incremental(1);
    let wanted = Wanted {
        filter: Filter {
            terms: vec![Term {
                owner: owner.to_bytes(),
                data_len: Some((8, 8)),
                bytes_at: vec![(0, b"pool".to_vec()), (4, b"1".to_vec())],
            }],
        },
        keys: HashSet::new(),
    };
    let keys = |incremental: Option<&Path>| {
        let found = read_with(Some(&full), incremental, &wanted, &Options::default()).unwrap();
        found.accounts.into_keys().collect::<HashSet<_>>()
    };
    assert_eq!(keys(None), [live.to_bytes(), died.to_bytes()].into());
    assert_eq!(keys(Some(&incremental)), [live.to_bytes()].into());
}

/// Makes a larger archive in the directory `OUT`, for measurements of the
/// tool: `ACCOUNTS` accounts in 64 slots, of the sizes and the share of
/// random bytes a ledger has roughly, one in 100 of owner `[1; 32]` and the
/// rest of owner `[2; 32]`.
#[test]
#[ignore = "makes a file for a measurement"]
fn make_a_large_archive() {
    const SLOTS: u64 = 64;
    let out = PathBuf::from(std::env::var("OUT").unwrap());
    let accounts: u64 = std::env::var("ACCOUNTS").unwrap().parse().unwrap();
    let mut random = random();
    let mut chain = Chain::zstd();
    for _ in 0..SLOTS {
        let writes: Vec<_> = (0..accounts / SLOTS)
            .map(|i| {
                let len = if i % 100 == 0 { 752 } else { 165 };
                let mut data = vec![0; len];
                for byte in data.iter_mut().take(len / 2) {
                    *byte = random() as u8;
                }
                let owner = Pubkey::new_from_array([if i % 100 == 0 { 1 } else { 2 }; 32]);
                (Pubkey::new_unique(), account(&owner, 2_039_280, &data))
            })
            .collect();
        chain.next(&writes);
    }
    let path = chain.full();
    fs::copy(&path, out.join(path.file_name().unwrap())).unwrap();
    for owner in [1, 2] {
        let dir = out.join(format!("owner-{owner}"));
        fs::create_dir(&dir).unwrap();
        let request = Request {
            number: 1,
            refused: None,
            shred_version: 1,
            least_slot: SLOTS,
            has_through: None,
            filter: Filter {
                terms: vec![Term::owner([owner; 32])],
            },
        };
        write_request(&dir.join(REQUEST_NAME), &request).unwrap();
    }
}
