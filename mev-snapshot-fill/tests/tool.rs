//! The fill tool as the operator runs it, on archives that the validator's
//! own code makes.
#![allow(clippy::arithmetic_side_effects)]

mod common;

use {
    agave_snapshots::{ArchiveFormat, ZstdConfig},
    common::{Chain, account, closed},
    mev_pool_cache::fill::{
        Filter, Next, REQUEST_NAME, RESULT_NAME, Request, Results, SLOT_HASHES, Same,
        SlotHashKeeper, Term, write_request,
    },
    mev_snapshot_fill::{
        archive::Name,
        fill::{LeftOut, Source, choose, open},
        sums::Sums,
    },
    solana_account::ReadableAccount,
    solana_pubkey::Pubkey,
    std::{
        collections::BTreeMap,
        fs,
        os::unix::{fs::MetadataExt, process::CommandExt},
        path::{Path, PathBuf},
        process::{Command, Output},
        thread::sleep,
        time::Duration,
    },
};

fn request(owner: &Pubkey, least_slot: u64, has_through: Option<u64>) -> Request {
    Request {
        number: 1,
        refused: None,
        shred_version: 7,
        least_slot,
        has_through,
        filter: Filter {
            terms: vec![Term::owner(owner.to_bytes())],
        },
    }
}

fn tool(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mev-snapshot-fill"));
    command.arg("--dir").arg(dir);
    command
}

fn code(output: &Output) -> i32 {
    println!("{}", String::from_utf8_lossy(&output.stdout));
    println!("{}", String::from_utf8_lossy(&output.stderr));
    output.status.code().unwrap()
}

/// The entries of a whole result, as the bank would state them.
fn entries(path: &Path) -> BTreeMap<[u8; 32], (Pubkey, u64, Vec<u8>)> {
    let mut results = Results::open(path).unwrap();
    let mut found = BTreeMap::new();
    loop {
        match results.next().unwrap() {
            Next::Entry(entry) => {
                let owner = Pubkey::new_from_array(entry.owner);
                let value = (owner, entry.lamports, entry.data);
                assert!(found.insert(entry.key, value).is_none());
            }
            Next::End(end) => {
                assert_eq!(end.entries, found.len() as u64);
                return found;
            }
        }
    }
}

#[test]
fn a_request_is_answered_from_the_archives_in_a_directory() {
    let owner = Pubkey::new_unique();
    let [a, b, c] = std::array::from_fn(|_| Pubkey::new_unique());
    let mut chain = Chain::zstd();
    let dir = chain.dir.path().join("fill");
    fs::create_dir(&dir).unwrap();
    let run = |chain: &Chain| {
        let mut command = tool(&dir);
        for name in ["full", "incremental"] {
            command.arg("--archives").arg(chain.dir.path().join(name));
        }
        code(&command.output().unwrap())
    };
    let (asked, result) = (dir.join(REQUEST_NAME), dir.join(RESULT_NAME));

    // No request; then no archive at all; then none that reaches S.
    assert_eq!(run(&chain), 3);
    write_request(&asked, &request(&owner, 3, None)).unwrap();
    assert_eq!(run(&chain), 2);
    chain.next(&[(a, account(&owner, 1, b"a")), (b, account(&owner, 1, b"b"))]);
    chain.full();
    chain.next(&[(c, account(&owner, 1, b"c"))]);
    chain.incremental(1);
    // A file that the validator is still writing has no final name.
    let temporary = chain
        .config
        .incremental_snapshot_archives_dir
        .join("tmp-snapshot-archive-3.tar.zst");
    fs::write(&temporary, b"not finished").unwrap();
    assert_eq!(run(&chain), 2);
    assert!(!result.exists());

    // One that does.
    chain.next(&[(a, closed()), (b, account(&owner, 2, b"bb"))]);
    let newest = chain.incremental(1);
    assert_eq!(run(&chain), 0);
    assert_eq!(entries(&result), chain.truth(&[owner]));
    assert_eq!(entries(&result).len(), 2);
    let results = Results::open(&result).unwrap();
    let header = results.header();
    assert_eq!((header.slot, header.since), (3, None));
    assert_eq!(header.shred_version, 7);
    assert_eq!(header.bank_hash, chain.bank.hash().to_bytes());
    assert_eq!(header.hard_forks, [(common::HARD_FORK, 1)]);
    assert_eq!(header.archives.len(), 2);
    assert_eq!(
        header.archives[1].name,
        newest.file_name().unwrap().to_str().unwrap()
    );
    assert!(header.archives.iter().all(|read| !read.sum_matched));

    // The bank hashes in it are those a module reads from its validator,
    // here one slot later.
    chain.next(&[]);
    let sysvar = Pubkey::new_from_array(SLOT_HASHES);
    let mut keeper = SlotHashKeeper::default();
    let at_3 = chain.bank.parent().unwrap().get_account(&sysvar).unwrap();
    assert!(keeper.keep(3, at_3.data()));
    assert_eq!(keeper.compare(header, 4), Same::Yes);
    // The same slots of another ledger.
    let mut other = Chain::zstd();
    for _ in 0..3 {
        other.next(&[]);
    }
    let mut keeper = SlotHashKeeper::default();
    assert!(keeper.keep(3, other.bank.get_account(&sysvar).unwrap().data()));
    assert_eq!(keeper.compare(header, 4), Same::No { slot: 2 });

    // Asked again, the result that is there does; for a later S it does
    // not, and stays until there is a better one.
    let before = fs::read(&result).unwrap();
    assert_eq!(run(&chain), 0);
    write_request(&asked, &request(&owner, 9, None)).unwrap();
    assert_eq!(run(&chain), 2);
    assert_eq!(fs::read(&result).unwrap(), before);
}

#[test]
fn an_incremental_archive_alone_does_only_if_the_module_has_its_base() {
    let owner = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    let dir = chain.dir.path().join("fill");
    fs::create_dir(&dir).unwrap();
    for _ in 0..2 {
        chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"old"))]);
    }
    chain.full();
    let late = Pubkey::new_unique();
    chain.next(&[(late, account(&owner, 1, b"late"))]);
    let incremental = chain.incremental(2);
    let run = |has_through| {
        let asked = dir.join(REQUEST_NAME);
        write_request(&asked, &request(&owner, 3, has_through)).unwrap();
        let mut command = tool(&dir);
        command.arg("--incremental").arg(&incremental);
        code(&command.output().unwrap())
    };
    assert_eq!(run(None), 1);
    assert_eq!(run(Some(1)), 1);
    assert!(!dir.join(RESULT_NAME).exists());
    assert_eq!(run(Some(2)), 0);
    let found = entries(&dir.join(RESULT_NAME));
    assert_eq!(found.into_keys().collect::<Vec<_>>(), [late.to_bytes()]);
}

#[test]
fn the_archives_that_reach_the_highest_slot_with_the_least_to_read_are_chosen() {
    let owner = Pubkey::new_unique();
    let names = |list: &[(Option<u64>, u64)]| {
        list.iter()
            .map(|(base, slot)| {
                let hash = Pubkey::default();
                let path = PathBuf::from(match base {
                    None => format!("snapshot-{slot}-{hash}.tar.zst"),
                    Some(base) => format!("incremental-snapshot-{base}-{slot}-{hash}.tar.zst"),
                });
                let name = Name::parse(&path).unwrap();
                (path, name)
            })
            .collect::<Vec<_>>()
    };
    let chosen = |list: &[(Option<u64>, u64)], least, has_through| {
        let slot = |path: Option<PathBuf>| path.map(|path| Name::parse(&path).unwrap().slot);
        choose(
            &names(list),
            &request(&owner, least, has_through),
            |_, _| true,
        )
        .map(|(full, incremental)| (slot(full), slot(incremental)))
    };
    let list = [
        (None, 100),
        (Some(100), 150),
        (None, 200),
        (Some(100), 200),
        (Some(200), 250),
        // Its base is not there.
        (Some(180), 260),
    ];
    assert_eq!(chosen(&list, 120, None), Ok((Some(200), Some(250))));
    assert_eq!(chosen(&list, 250, Some(179)), Ok((Some(200), Some(250))));
    assert_eq!(chosen(&list, 250, Some(200)), Ok((None, Some(260))));
    assert_eq!(chosen(&list, 251, None), Err(Some(250)));
    assert_eq!(chosen(&list[..4], 120, None), Ok((Some(200), None)));
    assert_eq!(chosen(&list[..4], 120, Some(100)), Ok((None, Some(200))));
    assert_eq!(chosen(&[], 0, None), Err(None));
}

#[test]
fn both_archives_are_open_before_one_is_read() {
    let owner = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
    chain.full();
    chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"y"))]);
    chain.incremental(1);
    let directories = vec![
        chain.config.full_snapshot_archives_dir.clone(),
        chain.config.incremental_snapshot_archives_dir.clone(),
    ];
    let request = request(&owner, 2, None);
    let archives = open(
        &Source::Directories(directories.clone()),
        &request,
        &Sums::default(),
        &LeftOut::default(),
    )
    .unwrap();
    for directory in directories {
        fs::remove_dir_all(directory).unwrap();
    }
    let result = chain.dir.path().join(RESULT_NAME);
    let mut pace = mev_snapshot_fill::pace::Pace::new(None);
    mev_snapshot_fill::fill::answer(&request, &archives, &result, 1 << 20, &mut pace).unwrap();
    assert_eq!(entries(&result), chain.truth(&[owner]));
}

#[test]
fn a_tool_that_is_killed_or_fails_leaves_no_result() {
    let owner = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    let dir = chain.dir.path().join("fill");
    fs::create_dir(&dir).unwrap();
    let mut data = vec![0_u8; 4 << 20];
    let mut state = 1_u64;
    for byte in &mut data {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        *byte = (state >> 56) as u8;
    }
    chain.next(&[
        (Pubkey::new_unique(), account(&owner, 1, &data)),
        (Pubkey::new_unique(), account(&owner, 1, b"small")),
    ]);
    let path = chain.full();
    write_request(&dir.join(REQUEST_NAME), &request(&owner, 1, None)).unwrap();
    let result = dir.join(RESULT_NAME);
    let mut slow = tool(&dir)
        .arg("--full")
        .arg(&path)
        .args(["--bytes-per-second", "100000"])
        .spawn()
        .unwrap();
    sleep(Duration::from_millis(500));
    assert!(slow.try_wait().unwrap().is_none());
    slow.kill().unwrap();
    slow.wait().unwrap();
    assert!(!result.exists());

    // Not enough memory for what passes.
    let output = tool(&dir)
        .arg("--full")
        .arg(&path)
        .args(["--max-bytes", "1000000"])
        .output()
        .unwrap();
    assert_eq!(code(&output), 1);
    // A truncated archive.
    let cut = dir.join(path.file_name().unwrap());
    let bytes = fs::read(&path).unwrap();
    fs::write(&cut, &bytes[..bytes.len() - 100]).unwrap();
    let output = tool(&dir).arg("--full").arg(&cut).output().unwrap();
    assert_eq!(code(&output), 1);
    assert!(!result.exists());

    let output = tool(&dir).arg("--full").arg(&path).output().unwrap();
    assert_eq!(code(&output), 0);
    assert_eq!(entries(&result), chain.truth(&[owner]));
    // Nothing temporary is left.
    let mut left: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("fill"))
        .collect();
    left.sort();
    assert_eq!(left, [REQUEST_NAME, RESULT_NAME]);
}

/// `--max-bytes` is a limit: a small filter takes little of it.
#[test]
fn the_memory_limit_is_not_taken_in_advance() {
    let owner = Pubkey::new_unique();
    let mut chain = Chain::zstd();
    chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
    let dir = chain.dir.path().join("fill");
    fs::create_dir(&dir).unwrap();
    write_request(&dir.join(REQUEST_NAME), &request(&owner, 1, None)).unwrap();
    // Not even the addresses for it: 1 GiB for a limit of 8 GiB.
    let mut tool = tool(&dir);
    tool.arg("--full").arg(chain.full());
    // SAFETY: one system call, which allocates nothing.
    unsafe {
        tool.pre_exec(|| {
            let most = libc::rlimit {
                rlim_cur: 1 << 30,
                rlim_max: 1 << 30,
            };
            match libc::setrlimit(libc::RLIMIT_AS, &most) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    let output = tool.output().unwrap();
    assert_eq!(code(&output), 0);
    assert_eq!(entries(&dir.join(RESULT_NAME)), chain.truth(&[owner]));
}

#[test]
fn wrong_arguments_are_refused() {
    let dir = tempfile::TempDir::new().unwrap();
    for args in [
        &[][..],
        &["--archives", "x", "--full", "y"],
        &["--full", "x", "--bytes-per-second", "0"],
        &["--full", "x", "--max-bytes", "many"],
        &["--full"],
        &["--full", "x", "--sha256"],
        &["--full", "x", "--single-pass"],
    ] {
        let output = tool(dir.path()).args(args).output().unwrap();
        assert_eq!(code(&output), 64, "{args:?}");
    }
}

fn sum_line(path: &Path) -> String {
    let output = Command::new("sha256sum").arg(path).output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn an_archive_is_compared_with_the_sum_given_for_it() {
    for format in [
        ArchiveFormat::TarZstd {
            config: ZstdConfig::default(),
        },
        ArchiveFormat::TarLz4,
    ] {
        let owner = Pubkey::new_unique();
        let mut chain = Chain::new(format);
        let dir = chain.dir.path().join("fill");
        fs::create_dir(&dir).unwrap();
        chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"old"))]);
        let full = chain.full();
        chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"new"))]);
        let incremental = chain.incremental(1);
        write_request(&dir.join(REQUEST_NAME), &request(&owner, 2, None)).unwrap();
        let (sums, result) = (dir.join("SUMS"), dir.join(RESULT_NAME));
        let run = |text: Option<&str>| {
            let mut command = tool(&dir);
            command.arg("--full").arg(&full);
            command.arg("--incremental").arg(&incremental);
            if let Some(text) = text {
                fs::write(&sums, text).unwrap();
                command.arg("--sha256").arg(&sums);
            }
            let output = command.output().unwrap();
            let text = String::from_utf8(output.stdout.clone()).unwrap();
            (code(&output), text.matches("no SHA-256 given").count())
        };
        let matched = || -> Vec<bool> {
            let results = Results::open(&result).unwrap();
            let archives = &results.header().archives;
            archives.iter().map(|read| read.sum_matched).collect()
        };
        let (a, b) = (sum_line(&full), sum_line(&incremental));

        // Either one that differs, and a file that is not one of sums.
        let wrong = |line: &str| format!("{}{}", "0".repeat(64), &line[64..]);
        assert_eq!(run(Some(&format!("{}{b}", wrong(&a)))), (1, 0));
        assert_eq!(run(Some(&format!("{a}{}", wrong(&b)))), (1, 0));
        assert_eq!(run(Some("no sum")).0, 1);
        assert!(!result.exists());

        // Each archive by itself.
        assert_eq!(run(Some(&b)), (0, 1));
        assert_eq!(matched(), [false, true]);
        assert_eq!(entries(&result), chain.truth(&[owner]));
        // That result does as long as there is no sum for the other.
        let before = fs::metadata(&result).unwrap().ino();
        assert_eq!(run(None), (0, 0));
        assert_eq!(run(Some(&b)), (0, 0));
        assert_eq!(fs::metadata(&result).unwrap().ino(), before);
        assert_eq!(run(Some(&format!("{}{b}", wrong(&a)))), (1, 0));
        assert_eq!(matched(), [false, true]);
        assert_eq!(run(Some(&format!("{a}{b}"))), (0, 0));
        assert_eq!(matched(), [true, true]);

        // A name the sums do not have: not compared, and said so.
        fs::remove_file(&result).unwrap();
        assert_eq!(run(Some(&format!("{}  other", &a[..64]))), (0, 2));
        assert_eq!(matched(), [false, false]);
    }
}
