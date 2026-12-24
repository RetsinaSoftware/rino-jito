//! The tool that stays running, on archives that the validator's own code
//! makes and, where it matters, with the real side of the module.
#![allow(clippy::arithmetic_side_effects)]

mod common;

use {
    common::{Chain, account},
    mev_pool_cache::{
        fill::{
            Filter, REQUEST_NAME, RESULT_NAME, Refused, Request, Results, SLOT_HASHES, Term, Why,
            write_request,
        },
        intake::{Intake, Step},
    },
    mev_snapshot_fill::{
        fill::{Job, LeftOut, Source, open},
        stay::{Service, Timing},
        sums::Sums,
    },
    solana_account::ReadableAccount,
    solana_pubkey::Pubkey,
    std::{
        fs,
        io::Read,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc::{Receiver, channel},
        },
        thread::{JoinHandle, sleep, spawn},
        time::{Duration, Instant},
    },
};

const LOOK: Duration = Duration::from_millis(20);
const WAIT: Duration = Duration::from_millis(1500);

/// The tool in a thread, with a directory of archives of its own.
struct Tool {
    dir: PathBuf,
    archives: PathBuf,
    owner: Pubkey,
    stop: &'static AtomicBool,
    lines: Receiver<String>,
    log: Vec<(Instant, String)>,
    thread: Option<JoinHandle<()>>,
}

impl Tool {
    fn start(chain: &Chain, owner: Pubkey, bytes_per_second: Option<u64>) -> Self {
        let dir = chain
            .dir
            .path()
            .join(format!("fill-{}", Pubkey::new_unique()));
        let archives = dir.join("archives");
        fs::create_dir_all(&archives).unwrap();
        let stop: &'static AtomicBool = Box::leak(Box::default());
        let (to, lines) = channel();
        let mut service = Service::new(
            dir.clone(),
            Source::Directories(vec![archives.clone()]),
            stop,
            Box::new(move |line| drop(to.send(line))),
        );
        service.timing = Timing {
            look: LOOK,
            wait: WAIT,
        };
        service.bytes_per_second = bytes_per_second;
        Self {
            dir,
            archives,
            owner,
            stop,
            lines,
            log: Vec::new(),
            thread: Some(spawn(move || service.run())),
        }
    }

    fn request(&self, number: u64, least_slot: u64) -> Request {
        Request {
            number,
            refused: None,
            shred_version: 7,
            least_slot,
            has_through: None,
            filter: Filter {
                terms: vec![Term::owner(self.owner.to_bytes())],
            },
        }
    }

    fn ask(&self, request: &Request) {
        write_request(&self.dir.join(REQUEST_NAME), request).unwrap();
    }

    fn refuse(&self, number: u64, least_slot: u64, why: Why) {
        self.ask(&Request {
            refused: Some(Refused { number, why }),
            ..self.request(number + 1, least_slot)
        });
    }

    /// Puts an archive there under its name at once, as the validator does.
    fn add(&self, archive: &Path) -> PathBuf {
        self.add_bytes(archive, &fs::read(archive).unwrap())
    }

    fn add_bytes(&self, archive: &Path, bytes: &[u8]) -> PathBuf {
        let temporary = self.dir.join("archive.tmp");
        fs::write(&temporary, bytes).unwrap();
        let to = self.archives.join(archive.file_name().unwrap());
        fs::rename(&temporary, &to).unwrap();
        to
    }

    /// The next line of the log that has `text`, and when it came. None of
    /// the lines before it may have one of `not`.
    fn until_not(&mut self, text: &str, not: &[&str]) -> (Instant, String) {
        // Also if other lines keep coming.
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let line = self
                .lines
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|_| panic!("no {text:?} in {:#?}", self.log));
            println!("{line}");
            self.log.push((Instant::now(), line.clone()));
            if line.contains(text) {
                return (Instant::now(), line);
            }
            assert!(!not.iter().any(|not| line.contains(not)), "{line}");
        }
    }

    fn until(&mut self, text: &str) -> (Instant, String) {
        self.until_not(text, &[])
    }

    /// Nothing is said for a while of many looks.
    fn quiet(&mut self) {
        let line = self.lines.recv_timeout(LOOK * 15);
        assert!(line.is_err(), "{line:?}");
    }

    fn slot(&self) -> Option<(u64, u64)> {
        let results = Results::open(&self.dir.join(RESULT_NAME)).ok()?;
        let found = (results.header().number, results.header().slot);
        results.check().unwrap();
        Some(found)
    }
}

impl Drop for Tool {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let start = Instant::now();
        self.thread.take().unwrap().join().unwrap();
        if !std::thread::panicking() {
            assert!(start.elapsed() < Duration::from_secs(2));
            assert!(!self.dir.join("fill.result.tmp").exists());
        }
    }
}

fn name(path: &Path) -> &str {
    path.file_name().unwrap().to_str().unwrap()
}

/// A chain with `slots` slots, an account of the owner in each, and a full
/// archive of each.
fn chain(slots: u64) -> (Chain, Pubkey, Vec<PathBuf>) {
    chain_after(Chain::zstd(), slots)
}

/// The same with archives of some megabytes, which a limited rate can slow
/// down: the tool reads one at a time.
fn large_chain(slots: u64) -> (Chain, Pubkey, Vec<PathBuf>) {
    let mut chain = Chain::zstd();
    fill_up(&mut chain);
    chain_after(chain, slots - 1)
}

/// A slot with five megabytes that do not compress.
fn fill_up(chain: &mut Chain) {
    let mut random = vec![0; 5 << 20];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut random)
        .unwrap();
    let filler = account(&Pubkey::new_unique(), 1, &random);
    chain.next(&[(Pubkey::new_unique(), filler)]);
}

fn chain_after(mut chain: Chain, slots: u64) -> (Chain, Pubkey, Vec<PathBuf>) {
    let owner = Pubkey::new_unique();
    let fulls = (0..slots)
        .map(|_| {
            chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
            chain.full()
        })
        .collect();
    (chain, owner, fulls)
}

/// A rate at which the file takes about this many seconds.
fn rate(path: &Path, seconds: f64) -> Option<u64> {
    Some((fs::metadata(path).unwrap().len() as f64 / seconds) as u64)
}

#[test]
fn the_order_of_tool_request_and_archives_does_not_matter() {
    let (chain, owner, fulls) = chain(2);
    let mut tool = Tool::start(&chain, owner, None);
    // Nothing is asked: nothing is said or read.
    tool.add(&fulls[0]);
    tool.quiet();
    // Nothing new enough is said once, and the archive is taken when it
    // comes.
    tool.ask(&tool.request(1, 2));
    tool.until("no archives up to slot 2 or later yet (newest: 1)");
    tool.quiet();
    tool.add(&fulls[1]);
    tool.until("result written: number=1 slot=2");
    assert_eq!(tool.slot(), Some((1, 2)));
    tool.quiet();
    // The module takes both files away when it is done.
    for file in [REQUEST_NAME, RESULT_NAME] {
        fs::remove_file(tool.dir.join(file)).unwrap();
    }
    tool.quiet();
    assert_eq!(tool.slot(), None);

    // A tool that starts later finds the request, and then the result.
    let (dir, archives) = (tool.dir.clone(), tool.archives.clone());
    tool.ask(&tool.request(5, 2));
    tool.until("result written: number=5");
    let before = fs::read(dir.join(RESULT_NAME)).unwrap();
    drop(tool);
    let mut later = Tool::start(&chain, owner, None);
    fs::copy(dir.join(REQUEST_NAME), later.dir.join(REQUEST_NAME)).unwrap();
    fs::copy(dir.join(RESULT_NAME), later.dir.join(RESULT_NAME)).unwrap();
    later.add(&archives.join(name(&fulls[1])));
    later.quiet();
    assert_eq!(fs::read(later.dir.join(RESULT_NAME)).unwrap(), before);
}

#[test]
fn a_request_written_during_a_read_is_seen() {
    // The archives of the slots 2, 3 and 4.
    let (chain, owner, fulls) = large_chain(4);
    // S within what the archive reaches: the read goes on.
    let mut tool = Tool::start(&chain, owner, rate(&fulls[1], 1.0));
    tool.add(&fulls[1]);
    tool.ask(&tool.request(1, 2));
    tool.until("reading");
    tool.ask(&tool.request(1, 3));
    tool.until_not("result written: number=1 slot=3", &["reading"]);
    tool.quiet();
    assert_eq!(tool.slot(), Some((1, 3)));

    // S past it: the read ends early, and nothing is written. The next
    // archive answers.
    let mut tool = Tool::start(&chain, owner, rate(&fulls[1], 4.0));
    tool.add(&fulls[1]);
    tool.ask(&tool.request(1, 2));
    let (began, _) = tool.until("reading");
    tool.ask(&tool.request(1, 4));
    let (ended, _) = tool.until_not("no archives up to slot 4", &["whole archive", "result"]);
    assert!(ended - began < Duration::from_secs(2));
    assert_eq!(tool.slot(), None);
    tool.add(&fulls[2]);
    tool.until(name(&fulls[2]));
    // The request is taken back: the read ends as well.
    fs::remove_file(tool.dir.join(REQUEST_NAME)).unwrap();
    sleep(LOOK * 20);
    tool.ask(&tool.request(1, 4));
    tool.until_not("reading", &["result"]);

    // L is lost while an incremental archive alone is read.
    let mut chain = chain;
    fill_up(&mut chain);
    let incremental = chain.incremental(4);
    let mut tool = Tool::start(&chain, owner, rate(&incremental, 4.0));
    tool.add(&incremental);
    let has = Request {
        has_through: Some(4),
        ..tool.request(1, 5)
    };
    tool.ask(&has);
    tool.until("reading");
    tool.ask(&tool.request(1, 5));
    tool.until_not("no archives up to slot 5", &["result written"]);
}

#[test]
fn a_result_of_another_ledger_is_followed_by_the_next_older_pair() {
    let (chain, owner, fulls) = chain(4);
    let mut tool = Tool::start(&chain, owner, None);
    for full in &fulls[1..] {
        tool.add(full);
    }
    tool.ask(&tool.request(10, 2));
    for (number, slot) in [(10, 4), (11, 3), (12, 2)] {
        tool.until(&format!("result written: number={number} slot={slot}"));
        tool.refuse(number, 2, Why::Ledger);
        let (_, line) = tool.until("the module refused");
        assert!(
            line.contains(&format!("result {number} (another ledger")),
            "{line}"
        );
        assert!(line.contains(name(&fulls[slot as usize - 1])), "{line}");
    }
    // None is left: said once, and nothing is read.
    tool.until("no archives up to slot 2");
    tool.quiet();
    // S moves, and still none is left.
    tool.ask(&Request {
        refused: Some(Refused {
            number: 12,
            why: Why::Ledger,
        }),
        ..tool.request(13, 3)
    });
    tool.until_not("no archives up to slot 3", &["the module refused"]);
    tool.quiet();
    // A new file, here under a name that was left out.
    tool.add(&fulls[3]);
    tool.until("result written: number=13 slot=4");
}

#[test]
fn a_module_started_again_speaks_against_no_archive() {
    let (chain, owner, fulls) = chain(1);
    let mut tool = Tool::start(&chain, owner, None);
    tool.add(&fulls[0]);
    tool.ask(&tool.request(10, 1));
    tool.until("result written: number=10 slot=1");
    // Another number, with no refusal and with one of a result that the
    // tool never made.
    tool.ask(&tool.request(500, 1));
    tool.until_not("result written: number=500 slot=1", &["left out"]);
    tool.refuse(700, 1, Why::Ledger);
    tool.until_not("result written: number=701 slot=1", &["left out"]);
}

#[test]
fn a_tool_started_again_still_knows_which_archive_was_refused() {
    let (chain, owner, fulls) = chain(2);
    let mut tool = Tool::start(&chain, owner, None);
    for full in &fulls {
        tool.add(full);
    }
    tool.ask(&tool.request(10, 1));
    tool.until("result written: number=10 slot=2");
    let mut later = Tool::start(&chain, owner, None);
    for full in &fulls {
        later.add(full);
    }
    fs::copy(tool.dir.join(RESULT_NAME), later.dir.join(RESULT_NAME)).unwrap();
    later.refuse(10, 1, Why::Ledger);
    later.until("the module refused result 10");
    later.until_not("result written: number=11 slot=1", &["slot=2"]);

    // So does a single run by hand.
    tool.stop.store(true, Ordering::Relaxed);
    sleep(Duration::from_millis(300));
    tool.refuse(10, 1, Why::Ledger);
    let output = Command::new(env!("CARGO_BIN_EXE_mev-snapshot-fill"))
        .arg("--dir")
        .arg(&tool.dir)
        .arg("--archives")
        .arg(&tool.archives)
        .output()
        .unwrap();
    println!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(output.status.success());
    assert_eq!(tool.slot(), Some((11, 1)));
}

#[test]
fn a_result_that_was_not_whole_is_made_again_from_the_same_archives() {
    let (chain, owner, fulls) = chain(2);
    let mut tool = Tool::start(&chain, owner, None);
    for full in &fulls {
        tool.add(full);
    }
    tool.ask(&tool.request(10, 1));
    tool.until("result written: number=10 slot=2");
    tool.refuse(10, 1, Why::Result);
    let (first, line) = tool.until("the module refused");
    assert!(
        line.contains("result 10 (the result file was not whole"),
        "{line}"
    );
    let (made, _) = tool.until_not("result written: number=11 slot=2", &["left out"]);
    assert!(made - first < WAIT);
    // The second time in a row it waits.
    tool.refuse(11, 1, Why::Result);
    let (second, _) = tool.until("2 in a row");
    let (made, _) = tool.until_not(
        "result written: number=12 slot=2",
        &["left out", "reading /x"],
    );
    assert!(made - second >= WAIT - LOOK, "{:?}", made - second);

    // So does a result that somebody takes away.
    let mut tool = Tool::start(&chain, owner, None);
    tool.add(&fulls[1]);
    tool.ask(&tool.request(10, 1));
    tool.until("result written");
    fs::remove_file(tool.dir.join(RESULT_NAME)).unwrap();
    tool.until("the result is gone");
    tool.until("result written");
    fs::remove_file(tool.dir.join(RESULT_NAME)).unwrap();
    let (second, _) = tool.until("2 in a row");
    let (made, _) = tool.until("result written");
    assert!(made - second >= WAIT - LOOK, "{:?}", made - second);
}

#[test]
fn a_damaged_full_archive_is_left_out_with_all_that_build_on_it() {
    let (mut chain, owner, fulls) = chain(2);
    let mut increments = Vec::new();
    for _ in 0..2 {
        chain.next(&[(Pubkey::new_unique(), account(&owner, 1, b"y"))]);
        increments.push((chain.incremental(1), chain.incremental(2)));
    }
    let mut tool = Tool::start(&chain, owner, None);
    let mut bytes = fs::read(&fulls[1]).unwrap();
    bytes.truncate(bytes.len() - 100);
    let damaged = tool.add_bytes(&fulls[1], &bytes);
    // The pair on it is the better one: less to read, the same slot.
    tool.add(&increments[0].1);
    tool.ask(&tool.request(1, 3));
    let (_, line) = tool.until("left out until the file changes");
    assert!(line.contains(name(&damaged)), "{line}");
    tool.until_not("no archives up to slot 3", &["the next try"]);
    // The next incremental one on it does not bring it back.
    tool.add(&increments[1].1);
    tool.quiet();
    // An older pair that reaches S is taken.
    tool.add(&fulls[0]);
    tool.add(&increments[0].0);
    tool.until_not("result written: number=1 slot=3", &[name(&damaged)]);

    // Repaired, it is another file.
    tool.ask(&tool.request(1, 4));
    tool.until("no archives up to slot 4");
    tool.add(&fulls[1]);
    tool.until("result written: number=1 slot=4");
}

#[test]
fn a_file_that_keeps_changing_is_not_read_again_at_once() {
    let (chain, owner, fulls) = chain(1);
    let mut tool = Tool::start(&chain, owner, None);
    let bytes = fs::read(&fulls[0]).unwrap();
    tool.ask(&tool.request(1, 1));
    tool.add_bytes(&fulls[0], &bytes[..bytes.len() / 2]);
    tool.until("left out until the file changes");
    tool.add_bytes(&fulls[0], &bytes[..bytes.len() / 2 + 100]);
    tool.until("left out until the file changes");
    let (second, _) = tool.until("the next try is in");
    tool.add(&fulls[0]);
    let (made, _) = tool.until("result written: number=1 slot=1");
    assert!(made - second >= WAIT - LOOK, "{:?}", made - second);
}

#[test]
fn an_old_result_goes_before_the_next_one_is_begun_unless_it_still_answers() {
    let (chain, owner, fulls) = large_chain(3);
    let mut tool = Tool::start(&chain, owner, rate(&fulls[1], 0.8));
    tool.add(&fulls[0]);
    tool.ask(&tool.request(1, 2));
    tool.until("result written: number=1 slot=2");
    // It still answers: a better archive does not matter.
    tool.add(&fulls[1]);
    tool.quiet();
    assert_eq!(tool.slot(), Some((1, 2)));
    tool.ask(&tool.request(1, 3));
    tool.until("reading");
    sleep(LOOK * 5);
    assert!(!tool.dir.join(RESULT_NAME).exists());
    tool.until("result written: number=1 slot=3");
}

/// The module itself and the tool that stays: an archive of another ledger,
/// a result that is damaged on its way, then a good one.
#[test]
fn the_module_and_the_tool_come_to_an_end_by_themselves() {
    let (good, owner, _) = chain(3);
    let mut foreign = Chain::zstd();
    for _ in 0..4 {
        foreign.next(&[(Pubkey::new_unique(), account(&owner, 1, b"bad"))]);
    }
    let mut tool = Tool::start(&good, owner, None);
    tool.add(&good.full());
    let other = tool.add(&foreign.full());
    let filter = tool.request(1, 1).filter;
    let mut module = Intake::start(&tool.dir, filter, 7, Duration::from_millis(5)).unwrap();
    let sysvar = Pubkey::new_from_array(SLOT_HASHES);
    let hashes = good.bank.get_account(&sysvar).unwrap();
    assert!(module.on_slot_hashes(3, hashes.data()));
    module.need(3, None);
    let (start, mut stored) = (Instant::now(), 0);
    let (mut refused, mut cut) = (false, false);
    while module.stored().is_none() {
        assert!(start.elapsed() < Duration::from_secs(20), "stands still");
        // The root stays below the good archive until one result was cut.
        let root = if refused && !cut { 2 } else { 9 };
        match module.poll(root) {
            Step::Log(line) => {
                println!("module: {line}");
                refused = refused || line.contains("another ledger");
            }
            Step::Store(batch) => stored += batch.len(),
            _ => {}
        }
        if !cut && tool.slot_unless_gone() == Some(3) {
            let path = tool.dir.join(RESULT_NAME);
            let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(file.metadata().unwrap().len() - 8).unwrap();
            cut = true;
        }
        sleep(Duration::from_millis(1));
    }
    assert_eq!((module.stored(), stored), (Some(3), 3));
    let (_, line) = tool.until("left out");
    assert!(line.contains(name(&other)), "{line}");
    module.complete();
}

impl Tool {
    fn slot_unless_gone(&self) -> Option<u64> {
        let results = Results::open(&self.dir.join(RESULT_NAME)).ok()?;
        let slot = results.header().slot;
        results.check().ok().map(|_| slot)
    }
}

fn process(tool: &Tool, args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_mev-snapshot-fill"))
        .arg("--stay")
        .arg("--dir")
        .arg(&tool.dir)
        .arg("--archives")
        .arg(&tool.archives)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn a_signal_ends_the_tool_in_order_at_any_point() {
    let (chain, owner, fulls) = large_chain(2);
    // Only its directories are used here.
    let tool = Tool::start(&chain, owner, None);
    tool.stop.store(true, Ordering::Relaxed);
    sleep(Duration::from_millis(300));
    let (result, temporary) = (tool.dir.join(RESULT_NAME), tool.dir.join("fill.result.tmp"));
    let ends = |mut child: Child| {
        let start = Instant::now();
        assert_eq!(
            unsafe { libc::kill(i32::try_from(child.id()).unwrap(), libc::SIGTERM) },
            0
        );
        assert_eq!(child.wait().unwrap().code(), Some(0));
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!temporary.exists());
    };
    // While it waits. What a run that was killed has left is gone then.
    fs::write(&temporary, b"half a result").unwrap();
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600)).unwrap();
    let child = process(&tool, &[]);
    let start = Instant::now();
    while temporary.exists() {
        assert!(start.elapsed() < Duration::from_secs(10));
        sleep(Duration::from_millis(5));
    }
    ends(child);
    // While it reads.
    tool.add(&fulls[0]);
    tool.ask(&tool.request(1, 2));
    let child = process(&tool, &["--bytes-per-second", "1000000"]);
    sleep(Duration::from_millis(700));
    ends(child);
    assert!(!result.exists());
    // At any point: a result that is there is whole.
    for after in 0..40 {
        let _ = fs::remove_file(&result);
        let child = process(&tool, &[]);
        sleep(Duration::from_millis(after));
        // Before the signal has a handler it ends the process as well.
        let mut child = child;
        unsafe { libc::kill(i32::try_from(child.id()).unwrap(), libc::SIGTERM) };
        child.wait().unwrap();
        if result.exists() {
            assert_eq!(tool.slot(), Some((1, 2)));
        }
    }
}

// The tests named `review_` are further checks.

fn turn(module: &mut Intake, root: u64, for_: Duration, got: &mut Vec<Vec<u8>>) -> bool {
    let start = Instant::now();
    while start.elapsed() < for_ {
        match module.poll(root) {
            Step::Log(line) => println!("module: {line}"),
            Step::Store(batch) => got.extend(batch.iter().map(|(.., d)| d.to_vec())),
            Step::Stored { .. } => return true,
            Step::Idle => sleep(Duration::from_millis(1)),
        }
    }
    module.stored().is_some()
}

/// The directory cannot be written to for a moment (full, read only) just
/// when the module asks.
#[test]
fn review_a_request_that_could_not_be_written_is_written_later() {
    let (good, owner, fulls) = chain(3);
    let tool = Tool::start(&good, owner, None);
    tool.add(&fulls[2]);
    let filter = tool.request(1, 1).filter;
    let mut module = Intake::start(&tool.dir, filter, 7, Duration::from_millis(5)).unwrap();
    let hashes = good
        .bank
        .get_account(&Pubkey::new_from_array(SLOT_HASHES))
        .unwrap();
    assert!(module.on_slot_hashes(3, hashes.data()));
    fs::set_permissions(&tool.dir, fs::Permissions::from_mode(0o500)).unwrap();
    module.need(3, None);
    let mut got = Vec::new();
    turn(&mut module, 9, Duration::from_millis(200), &mut got);
    fs::set_permissions(&tool.dir, fs::Permissions::from_mode(0o700)).unwrap();
    let ok = turn(&mut module, 9, Duration::from_secs(8), &mut got);
    while let Ok(l) = tool.lines.try_recv() {
        println!("tool: {l}");
    }
    assert!(
        ok,
        "stands still; request there: {}",
        tool.dir.join(REQUEST_NAME).exists()
    );
}

/// Two full archives of the slot of the base, in two directories, the
/// first of another ledger.
#[test]
fn review_the_right_base_is_found_beside_a_foreign_one() {
    let (mut good, owner, fulls) = chain(2);
    let (foreign, _, foreign_fulls) = chain(2);
    good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"y"))]);
    let inc = good.incremental(2);
    let _ = &foreign;
    let tool = Tool::start(&good, owner, None);
    tool.stop.store(true, Ordering::Relaxed);
    for foreign_first in [false, true] {
        let d = tool.dir.join(format!("x{foreign_first}"));
        let (a, b) = (d.join("a"), d.join("b"));
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let (f, g) = if foreign_first { (&a, &b) } else { (&b, &a) };
        fs::copy(&foreign_fulls[1], f.join(name(&foreign_fulls[1]))).unwrap();
        fs::copy(&fulls[1], g.join(name(&fulls[1]))).unwrap();
        fs::copy(&inc, g.join(name(&inc))).unwrap();
        write_request(&d.join(REQUEST_NAME), &tool.request(1, 3)).unwrap();
        let stop: &'static AtomicBool = Box::leak(Box::default());
        let mut s = Service::new(
            d.clone(),
            Source::Directories(vec![a, b]),
            stop,
            Box::new(move |l| println!("foreign first {foreign_first}: {l}")),
        );
        s.timing = Timing {
            look: LOOK,
            wait: Duration::from_millis(200),
        };
        let t = spawn(move || s.run());
        sleep(Duration::from_secs(3));
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap();
        let results = Results::open(&d.join(RESULT_NAME)).unwrap();
        assert_eq!(results.header().slot, 3, "foreign first {foreign_first}");
    }
}

/// The best archive cannot be opened, for good; another one answers too.
#[test]
fn review_an_archive_that_cannot_be_opened() {
    let (good, owner, fulls) = chain(2);
    let mut tool = Tool::start(&good, owner, None);
    tool.add(&fulls[0]);
    let p = tool.add(&fulls[1]);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o0)).unwrap();
    tool.ask(&tool.request(1, 1));
    sleep(WAIT * 4);
    while let Ok(l) = tool.lines.try_recv() {
        println!("tool: {l}");
    }
    assert_eq!(tool.slot(), Some((1, 1)), "unreadable newest");
    tool.log.clear();
}

/// Module and tool together under faults; then the faults end.
#[test]
fn review_random_faults_never_leave_the_two_standing() {
    let n: u64 = std::env::var("R_WORLDS").map_or(8, |v| v.parse().unwrap());
    let (mut good, owner, mut fulls) = chain(1);
    let hashes = good
        .bank
        .get_account(&Pubkey::new_from_array(SLOT_HASHES))
        .unwrap();
    for _ in 0..2 {
        good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
        fulls.push(good.full());
    }
    let mut incs = Vec::new();
    for _ in 0..3 {
        good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
        incs.push(good.incremental(2));
        incs.push(good.incremental(3));
        fulls.push(good.full());
    }
    let mut bad = Chain::zstd();
    let mut foreign = Vec::new();
    for _ in 0..8 {
        bad.next(&[(Pubkey::new_unique(), account(&owner, 1, b"bad"))]);
        foreign.push(bad.full());
    }
    good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
    let last = good.full();
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut rnd = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 11) % n
    };
    let (mut slowest, mut during) = (Duration::ZERO, 0);
    let mut faults = [0u64; 10];
    let (mut ever, mut seen) = (0u64, [0u64; 5]);
    for world in 0..n {
        let mut tool = Tool::start(&good, owner, None);
        let mut s = 1 + rnd(4);
        let mut through = (rnd(4) == 0).then_some(2);
        let filter = tool.request(1, 1).filter;
        let new = |tool: &Tool| {
            let mut m =
                Intake::start(&tool.dir, filter.clone(), 7, Duration::from_millis(3)).unwrap();
            assert!(m.on_slot_hashes(1, hashes.data()));
            m
        };
        let mut module = new(&tool);
        module.need(s, through);
        let mut got = Vec::new();
        for _ in 0..30 {
            let what = rnd(10);
            faults[what as usize] += 1;
            let result = tool.dir.join(RESULT_NAME);
            match what {
                0 => {
                    tool.add(&fulls[rnd(6) as usize]);
                }
                1 => {
                    tool.add(&incs[rnd(6) as usize]);
                }
                2 => {
                    if rnd(3) == 0 {
                        tool.add(&foreign[rnd(8) as usize]);
                    }
                }
                3 => {
                    let f = &fulls[rnd(6) as usize];
                    let b = fs::read(f).unwrap();
                    tool.add_bytes(f, &b[..rnd(b.len() as u64) as usize]);
                }
                4 => {
                    if let Ok(mut b) = fs::read(&result) {
                        let at = rnd(b.len() as u64) as usize;
                        b[at] ^= 1;
                        let _ = fs::write(&result, &b);
                    }
                }
                5 => {
                    if let Ok(f) = fs::OpenOptions::new().write(true).open(&result) {
                        f.set_len(rnd(400)).unwrap();
                    }
                }
                6 => {
                    let _ = fs::remove_file(&result);
                }
                7 => {
                    s = (s + rnd(2)).min(6);
                    if rnd(3) == 0 {
                        through = None;
                    }
                    module.need(s, through);
                }
                8 => {
                    drop(module);
                    module = new(&tool);
                    module.need(s, through);
                    got.clear();
                }
                _ => {
                    // The tool ends and another one starts in its place.
                    tool.stop.store(true, Ordering::Relaxed);
                    tool.thread.take().unwrap().join().unwrap();
                    let stop: &'static AtomicBool = Box::leak(Box::default());
                    let (to, lines) = channel();
                    let mut service = Service::new(
                        tool.dir.clone(),
                        Source::Directories(vec![tool.archives.clone()]),
                        stop,
                        Box::new(move |l| drop(to.send(l))),
                    );
                    service.timing = Timing {
                        look: LOOK,
                        wait: Duration::from_millis(300),
                    };
                    tool.stop = stop;
                    tool.lines = lines;
                    tool.thread = Some(spawn(move || service.run()));
                }
            }
            let root = if rnd(4) == 0 { rnd(9) } else { 9 };
            turn(&mut module, root, Duration::from_millis(rnd(120)), &mut got);
            ever += u64::from(module.stored().is_some());
            while let Ok(l) = tool.lines.try_recv() {
                for (i, t) in [
                    "result written",
                    "refused result",
                    "left out",
                    "in a row",
                    "gone, and",
                ]
                .iter()
                .enumerate()
                {
                    seen[i] += u64::from(l.contains(t));
                }
            }
        }
        if module.stored().is_some() {
            during += 1;
        }
        tool.add(&last);
        let start = Instant::now();
        while module.stored().is_none() {
            turn(&mut module, 9, Duration::from_millis(50), &mut got);
            if start.elapsed() > Duration::from_secs(15) {
                while let Ok(l) = tool.lines.try_recv() {
                    println!("tool: {l}");
                }
                panic!("world {world} stands still, S {s} through {through:?}");
            }
        }
        slowest = slowest.max(start.elapsed());
        assert!(module.stored().unwrap() >= s);
        assert!(got.iter().all(|d| d == b"x"), "foreign entries");
    }
    println!(
        "{n} worlds, stored before the end {during}, slowest end {slowest:?}, operations \
         {faults:?}, steps that ended stored {ever}, written/refused/left out/in a row/gone \
         {seen:?}"
    );
}

/// What does not fit is the pair: the full archive is taken with a later
/// incremental one.
#[test]
fn a_foreign_incremental_archive_does_not_take_the_full_one_away() {
    let (mut good, owner, fulls) = chain(2);
    let (mut foreign, ..) = chain(2);
    foreign.next(&[]);
    let mut tool = Tool::start(&good, owner, None);
    let full = tool.add(&fulls[1]);
    let wrong = tool.add(&foreign.incremental(2));
    tool.ask(&tool.request(1, 3));
    let (_, line) = tool.until("not taken together");
    for path in [&full, &wrong] {
        assert!(line.contains(name(path)), "{line}");
    }
    // Said once, and nothing is read again.
    tool.until("no archives up to slot 3");
    tool.quiet();
    good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"y"))]);
    tool.add(&good.incremental(2));
    tool.until_not("result written: number=1 slot=3", &["left out"]);

    // The other way round: the incremental archive with another full one of
    // the same slot, which comes later.
    let mut tool = Tool::start(&good, owner, None);
    let (_first, _, firsts) = chain(2);
    tool.add(&firsts[1]);
    tool.add(&good.incremental(2));
    tool.ask(&tool.request(1, 3));
    tool.until("not taken together");
    tool.until("no archives up to slot 3");
    tool.add(&fulls[1]);
    tool.until_not("result written: number=1 slot=3", &["left out"]);
}

/// The right to read an archive is given later, which does not change the
/// file.
#[test]
fn an_archive_that_could_not_be_opened_is_taken_once_it_can_be() {
    let (good, owner, fulls) = chain(1);
    let mut tool = Tool::start(&good, owner, None);
    tool.ask(&tool.request(1, 1));
    tool.until("no archives up to slot 1");
    let secret = tool.dir.join("secret");
    fs::copy(&fulls[0], &secret).unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o0)).unwrap();
    let archive = tool.archives.join(name(&fulls[0]));
    fs::rename(&secret, &archive).unwrap();
    tool.until("left out until it can be opened");
    tool.quiet();
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o600)).unwrap();
    tool.until("result written: number=1 slot=1");
}

#[test]
fn a_read_ends_when_the_request_is_taken_away() {
    static STOP: AtomicBool = AtomicBool::new(false);
    let (chain, owner, fulls) = large_chain(2);
    let tool = Tool::start(&chain, owner, None);
    tool.stop.store(true, Ordering::Relaxed);
    let dir = tool.dir.join("job");
    fs::create_dir(&dir).unwrap();
    let source = Source::Paths {
        full: Some(fulls[0].clone()),
        incremental: None,
    };
    let (sums, request) = (Sums::default(), tool.request(1, 1));
    let path = dir.join(REQUEST_NAME);
    write_request(&path, &request).unwrap();
    let archives = open(&source, &request, &sums, &LeftOut::default()).unwrap();
    let job = Job {
        dir: &dir,
        sums: &sums,
        bytes_per_second: rate(&fulls[0], 8.0),
        max_bytes: 1 << 30,
        stop: &STOP,
        look: LOOK,
    };
    let start = Instant::now();
    let done = job.run(&request, &archives, &mut |line| {
        if line.starts_with("reading") {
            fs::remove_file(&path).unwrap();
        }
    });
    assert!(done.is_err());
    assert!(start.elapsed() < Duration::from_secs(3));
}

/// The module takes the request away after the last look of the read.
#[test]
fn a_result_nobody_asks_for_any_more_does_not_stay() {
    static STOP: AtomicBool = AtomicBool::new(false);
    let (chain, owner, fulls) = chain(2);
    let tool = Tool::start(&chain, owner, None);
    tool.stop.store(true, Ordering::Relaxed);
    let dir = tool.dir.join("job");
    fs::create_dir(&dir).unwrap();
    let source = Source::Paths {
        full: Some(fulls[1].clone()),
        incremental: None,
    };
    let sums = Sums::default();
    let request = tool.request(1, 1);
    let path = dir.join(REQUEST_NAME);
    let run = |meanwhile: &dyn Fn()| {
        write_request(&path, &request).unwrap();
        let archives = open(&source, &request, &sums, &LeftOut::default()).unwrap();
        let job = Job {
            dir: &dir,
            sums: &sums,
            bytes_per_second: None,
            max_bytes: 1 << 30,
            stop: &STOP,
            // No look falls into the read.
            look: Duration::from_secs(3600),
        };
        let done = job.run(&request, &archives, &mut |line| {
            if line.starts_with("reading") {
                meanwhile();
            }
        });
        (done.is_ok(), dir.join(RESULT_NAME).exists())
    };
    assert_eq!(run(&|| fs::remove_file(&path).unwrap()), (false, false));
    let other = || write_request(&path, &tool.request(2, 1)).unwrap();
    assert_eq!(run(&other), (false, false));
    // The same request with another S is judged by the next look.
    let moved = || write_request(&path, &tool.request(1, 2)).unwrap();
    assert_eq!(run(&moved), (true, true));
}

#[test]
fn r2_more_faults() {
    let n: u64 = std::env::var("R_WORLDS").map_or(8, |v| v.parse().unwrap());
    let (mut good, owner, mut fulls) = chain(1);
    let hashes = good
        .bank
        .get_account(&Pubkey::new_from_array(SLOT_HASHES))
        .unwrap();
    for _ in 0..2 {
        good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
        fulls.push(good.full());
    }
    let mut incs = Vec::new();
    for _ in 0..3 {
        good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
        incs.push(good.incremental(2));
        incs.push(good.incremental(3));
        fulls.push(good.full());
    }
    let mut bad = Chain::zstd();
    let mut foreign = Vec::new();
    let mut wrong = Vec::new();
    for i in 0..8 {
        bad.next(&[(Pubkey::new_unique(), account(&owner, 1, b"bad"))]);
        foreign.push(bad.full());
        if i >= 3 {
            wrong.push(bad.incremental(2));
            wrong.push(bad.incremental(3));
        }
    }
    good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"x"))]);
    let last = good.full();
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut rnd = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 11) % n
    };
    let (mut slowest, mut during) = (Duration::ZERO, 0);
    let mut faults = [0u64; 15];
    let (mut ever, mut seen) = (0u64, [0u64; 5]);
    for world in 0..n {
        let mut tool = Tool::start(&good, owner, None);
        let mut s = 1 + rnd(4);
        let mut through = (rnd(4) == 0).then_some(2);
        let filter = tool.request(1, 1).filter;
        let new = |tool: &Tool| {
            let mut m =
                Intake::start(&tool.dir, filter.clone(), 7, Duration::from_millis(3)).unwrap();
            assert!(m.on_slot_hashes(1, hashes.data()));
            m
        };
        let mut module = new(&tool);
        module.need(s, through);
        let mut got = Vec::new();
        for _ in 0..30 {
            let what = rnd(15);
            faults[what as usize] += 1;
            let result = tool.dir.join(RESULT_NAME);
            match what {
                0 => {
                    tool.add(&fulls[rnd(6) as usize]);
                }
                1 => {
                    tool.add(&incs[rnd(6) as usize]);
                }
                2 => {
                    if rnd(3) == 0 {
                        tool.add(&foreign[rnd(8) as usize]);
                    }
                }
                3 => {
                    let f = &fulls[rnd(6) as usize];
                    let b = fs::read(f).unwrap();
                    tool.add_bytes(f, &b[..rnd(b.len() as u64) as usize]);
                }
                4 => {
                    if let Ok(mut b) = fs::read(&result) {
                        let at = rnd(b.len() as u64) as usize;
                        b[at] ^= 1;
                        let _ = fs::write(&result, &b);
                    }
                }
                5 => {
                    if let Ok(f) = fs::OpenOptions::new().write(true).open(&result) {
                        f.set_len(rnd(400)).unwrap();
                    }
                }
                6 => {
                    let _ = fs::remove_file(&result);
                }
                7 => {
                    s = (s + rnd(2)).min(6);
                    if rnd(3) == 0 {
                        through = None;
                    }
                    module.need(s, through);
                }
                8 => {
                    drop(module);
                    module = new(&tool);
                    module.need(s, through);
                    got.clear();
                }
                10 => {
                    let _ = fs::remove_file(tool.dir.join(REQUEST_NAME));
                }
                11 => {
                    // dir read only for a moment, with a new need in it
                    fs::set_permissions(&tool.dir, fs::Permissions::from_mode(0o500)).unwrap();
                    s = (s + rnd(2)).min(6);
                    module.need(s, through);
                    turn(&mut module, 9, Duration::from_millis(rnd(40)), &mut got);
                    fs::set_permissions(&tool.dir, fs::Permissions::from_mode(0o700)).unwrap();
                }
                12 => {
                    tool.add(&wrong[rnd(wrong.len() as u64) as usize]);
                }
                13 | 14 => {
                    let all: Vec<_> = fs::read_dir(&tool.archives)
                        .unwrap()
                        .map(|e| e.unwrap().path())
                        .collect();
                    if !all.is_empty() {
                        let p = &all[rnd(all.len() as u64) as usize];
                        let m = if what == 13 { 0 } else { 0o600 };
                        fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
                    }
                }
                _ => {
                    // The tool ends and another one starts in its place.
                    tool.stop.store(true, Ordering::Relaxed);
                    tool.thread.take().unwrap().join().unwrap();
                    let stop: &'static AtomicBool = Box::leak(Box::default());
                    let (to, lines) = channel();
                    let mut service = Service::new(
                        tool.dir.clone(),
                        Source::Directories(vec![tool.archives.clone()]),
                        stop,
                        Box::new(move |l| drop(to.send(l))),
                    );
                    service.timing = Timing {
                        look: LOOK,
                        wait: Duration::from_millis(300),
                    };
                    tool.stop = stop;
                    tool.lines = lines;
                    tool.thread = Some(spawn(move || service.run()));
                }
            }
            let root = if rnd(4) == 0 { rnd(9) } else { 9 };
            turn(&mut module, root, Duration::from_millis(rnd(120)), &mut got);
            ever += u64::from(module.stored().is_some());
            while let Ok(l) = tool.lines.try_recv() {
                for (i, t) in [
                    "result written",
                    "refused result",
                    "left out",
                    "in a row",
                    "not taken together",
                ]
                .iter()
                .enumerate()
                {
                    seen[i] += u64::from(l.contains(t));
                }
            }
        }
        if module.stored().is_some() {
            during += 1;
        }
        tool.add(&last);
        let start = Instant::now();
        while module.stored().is_none() {
            turn(&mut module, 9, Duration::from_millis(50), &mut got);
            if start.elapsed() > Duration::from_secs(15) {
                while let Ok(l) = tool.lines.try_recv() {
                    println!("tool: {l}");
                }
                panic!("world {world} stands still, S {s} through {through:?}");
            }
        }
        slowest = slowest.max(start.elapsed());
        assert!(module.stored().unwrap() >= s);
        assert!(got.iter().all(|d| d == b"x"), "foreign entries");
    }
    println!(
        "{n} worlds, stored before the end {during}, slowest end {slowest:?}, operations \
         {faults:?}, steps that ended stored {ever}, written/refused/left out/in a row/gone \
         {seen:?}"
    );
}

/// The archive can be opened again just after the open failed.
#[test]
fn r2_an_open_that_failed_for_a_moment() {
    let (good, owner, fulls) = chain(1);
    let mut tool = Tool::start(&good, owner, None);
    tool.stop.store(true, Ordering::Relaxed);
    let d = tool.dir.join("x");
    let a = d.join("a");
    fs::create_dir_all(&a).unwrap();
    let p = a.join(name(&fulls[0]));
    fs::copy(&fulls[0], &p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o0)).unwrap();
    write_request(&d.join(REQUEST_NAME), &tool.request(1, 1)).unwrap();
    let stop: &'static AtomicBool = Box::leak(Box::default());
    let q = p.clone();
    let mut s = Service::new(
        d.clone(),
        Source::Directories(vec![a]),
        stop,
        Box::new(move |l| {
            println!("{l}");
            if l.contains("until it can be opened") {
                fs::set_permissions(&q, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }),
    );
    s.timing = Timing {
        look: LOOK,
        wait: Duration::from_millis(300),
    };
    let t = spawn(move || s.run());
    sleep(Duration::from_secs(4));
    stop.store(true, Ordering::Relaxed);
    t.join().unwrap();
    tool.log.clear();
    assert!(
        d.join(RESULT_NAME).exists(),
        "left out though it can be opened"
    );
}
