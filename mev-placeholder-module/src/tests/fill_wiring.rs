//! Part-D fill wiring tests (`mev-pool-cache::intake` <-> `mev-pool-cache::start`
//! <-> `mev-placeholder-module::{pools, mirror}`).
//!
//! Checks the cache intake and fill contract:
//! - `intake` owns the stored result; module calls `fill_complete(A)` after
//!   `CAUGHT_UP` and `need(S, has_through)` when `P` begins (or begins again).
//! - `NotKept` (cache full or watched list full) withdraws the request without
//!   moving `L` or clearing the missing mark, logged once with what to raise.
//! - Higher slot wins between fill and feed; file wins on equal slot;
//!   closed-then-refilled entries wait for a read by key and leave the file.
//! - Close before `A`, close after `A`, close between fill stored and `P`
//!   reaching `A`.
//! - Stop/crash between `L`, clearing the missing mark, and `intake.complete()`.

use {
    super::*,
    crate::mirror::MAX_DISCOVERED,
    mev_pool_cache::{
        file::{self, Ledger, Options},
        fill::{
            ArchiveRead, Filter, Header, REQUEST_NAME, RESULT_NAME, Request, ResultWriter,
            SLOT_HASHES, Term, read_request, write_request,
        },
        start::{Gap, Incomplete},
    },
    std::{
        path::{Path, PathBuf},
        thread::sleep,
    },
};

struct FillDir(PathBuf);

impl FillDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mev-ph-fill-wiring-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn request_path(&self) -> PathBuf {
        self.0.join(REQUEST_NAME)
    }

    fn result_path(&self) -> PathBuf {
        self.0.join(RESULT_NAME)
    }
}

impl Drop for FillDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bank_hash(slot: u64) -> [u8; 32] {
    let mut hash = [0x5Au8; 32];
    hash[..8].copy_from_slice(&slot.to_le_bytes());
    hash
}

fn slot_hashes_pairs(slot: u64) -> Vec<(u64, [u8; 32])> {
    let from = slot.saturating_sub(64);
    (from..slot).rev().map(|s| (s, bank_hash(s))).collect()
}

fn encode_slot_hashes(slot: u64) -> Vec<u8> {
    let pairs = slot_hashes_pairs(slot);
    let mut out = (pairs.len() as u64).to_le_bytes().to_vec();
    for (s, h) in pairs {
        out.extend_from_slice(&s.to_le_bytes());
        out.extend_from_slice(&h);
    }
    out
}

fn slot_hashes_reply(query_id: u64, bank: (u64, u64)) -> Vec<u8> {
    let sysvar_owner = [0xFFu8; 32];
    let data = encode_slot_hashes(bank.0);
    let fixed = QueryReply {
        prefix: prefix(T0 + 3, bank, 1),
        query_id,
        reply_flags: REPLY_FROZEN,
        ..QueryReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = QueryReplyEncoder::new(buf, &fixed).unwrap();
        encoder
            .account(&account(SLOT_HASHES, sysvar_owner, 1, data.len()), &data)
            .unwrap();
        encoder.finish().unwrap()
    })
}

fn fill_header(request: &Request, slot: u64, since: Option<u64>) -> Header {
    Header {
        number: request.number,
        shred_version: request.shred_version,
        filter: request.filter.clone(),
        slot,
        since,
        bank_hash: bank_hash(slot),
        slot_hashes: slot_hashes_pairs(slot),
        hard_forks: vec![],
        genesis_creation_time: 1,
        archives: vec![ArchiveRead {
            name: format!("snapshot-{slot}-test.tar.zst"),
            sum_matched: true,
        }],
    }
}

fn write_fill_result(
    dir: &FillDir,
    request: &Request,
    slot: u64,
    since: Option<u64>,
    entries: &[(Pubkey, Pubkey, u64, &[u8])],
) {
    let header = fill_header(request, slot, since);
    let mut writer = ResultWriter::new(&dir.result_path(), &header).unwrap();
    for (key, owner, at, data) in entries {
        writer.entry(key, owner, *at, 1_000, data).unwrap();
    }
    writer.finish().unwrap();
}

fn wait_request(dir: &FillDir, least_slot: u64) -> Request {
    let start = Instant::now();
    loop {
        if let Ok(req) = read_request(&dir.request_path())
            && req.least_slot >= least_slot
        {
            return req;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no fill.request with least_slot >= {least_slot}"
        );
        sleep(Duration::from_millis(5));
    }
}

fn wait_removed(dir: &FillDir) {
    let start = Instant::now();
    while dir.request_path().exists() || dir.result_path().exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "fill files still present: req={} res={}",
            dir.request_path().exists(),
            dir.result_path().exists()
        );
        sleep(Duration::from_millis(5));
    }
}

/// Answers any pending `GetAccounts` for `SLOT_HASHES`, leaving other sent
/// calls intact in the returned vector.
fn answer_slot_hashes(h: &mut Harness) -> Vec<Sent> {
    let mut other = Vec::new();
    for sent in h.fake.take() {
        match sent {
            Sent::GetAccounts { id, bank, keys } if keys == vec![SLOT_HASHES] => {
                h.feed(K, KIND_QUERY_REPLY, &slot_hashes_reply(id, bank));
            }
            sent => other.push(sent),
        }
    }
    other
}

/// Starts a module with `cache` + `cache_fill_dir` on a fresh file, brings up
/// the subscription and `P` at slot 11 (`S = 12`), and answers the initial
/// `SLOT_HASHES` read at `ROOT` (slot 10).
fn start_with_fill(file: &CacheFile, fill_dir: &FillDir, extra: &str) -> (Harness, Request) {
    let cfg = cache_config(
        file,
        &format!("cache_fill_dir={}\n{extra}", fill_dir.path().display()),
    );
    let mut h = Harness::new(&cfg);
    let sent = h.fake.take();
    assert!(
        matches!(&sent[..], [Sent::Subscribe { .. }, Sent::GetBanks(1)]),
        "{sent:?}"
    );
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.fake.take();
    // Initial GetBanks for tree.
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    // Now module asks SLOT_HASHES at ROOT (10) AND GetBanks for P!
    let other = answer_slot_hashes(&mut h);
    let p_banks_id = other
        .iter()
        .find_map(|sent| match sent {
            Sent::GetBanks(id) => Some(*id),
            _ => None,
        })
        .expect("expected GetBanks for P");
    // Create bank 11 before P's GetBanks reply so P begins at 11 (S = 12).
    h.event(BankEventKind::Created, (11, 101), ROOT, T0 + 10);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(p_banks_id, ROOT, T0 + 12));
    answer_slot_hashes(&mut h);
    assert_eq!(h.stats().pools.p.get(), 11);
    assert_eq!(h.stats().pools.p_from.get(), 12);
    let req = wait_request(fill_dir, 12);
    assert_eq!(req.shred_version, SHRED_VERSION);
    assert_eq!(req.least_slot, 12);
    assert_eq!(req.has_through, None);
    assert_eq!(
        req.filter,
        Filter {
            terms: vec![Term::owner(OWNER)],
        }
    );
    (h, req)
}

/// Polls `h` until `condition` holds, answering any `SLOT_HASHES` queries along
/// the way and returning all other host calls made during the wait.
fn poll_until(h: &mut Harness, what: &str, mut done: impl FnMut(&Harness) -> bool) -> Vec<Sent> {
    let start = Instant::now();
    let mut kept = Vec::new();
    while !done(h) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out: {what}"
        );
        h.tick();
        kept.extend(answer_slot_hashes(h));
        sleep(Duration::from_millis(5));
    }
    kept.extend(answer_slot_hashes(h));
    kept
}

/// Advances the chain from `parent` through `bank` (created, frozen, rooted,
/// caught up).
fn root_clean_bank(h: &mut Harness, bank: (u64, u64), parent: (u64, u64), t: u64) {
    h.event(BankEventKind::Created, bank, parent, t);
    h.event(BankEventKind::Frozen, bank, parent, t + 1);
    h.event(BankEventKind::Rooted, bank, parent, t + 2);
    h.caught_up(t + 10);
}

#[test]
fn cache_fill_dir_config_validation() {
    for bad in ["cache_fill_dir=/tmp/f\n", "cache=/tmp/c\ncache_fill_dir=\n"] {
        let cfg = Config::parse(bad.as_bytes()).unwrap();
        assert!(crate::config::Settings::parse(&cfg).is_err(), "{bad:?}");
    }
    let good = "cache=/tmp/c\ncache_fill_dir=/tmp/f\n";
    let settings =
        crate::config::Settings::parse(&Config::parse(good.as_bytes()).unwrap()).unwrap();
    assert_eq!(settings.cache.unwrap().fill_dir.as_deref(), Some("/tmp/f"));
}

/// End-to-end unit fill through real `Intake`, `SLOT_HASHES` verification,
/// `Step::Store`/`Stored`, `CAUGHT_UP` -> `fill_complete(A)` -> `L`, clear
/// mark, and `intake.complete()`.
#[test]
fn fill_intake_completes_after_caught_up_and_reads_new_key_by_key() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    let (mut h, req) = start_with_fill(&file, &dir, "");
    let b11 = (11, 101);
    let b12 = (12, 102);

    // Freeze and root b11 and b12 (without CAUGHT_UP for b12 yet).
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 25);
    h.event(BankEventKind::Created, b12, b11, T0 + 30);
    h.event(BankEventKind::Frozen, b12, b11, T0 + 31);
    h.event(BankEventKind::Rooted, b12, b11, T0 + 32);
    // P is still 11 (< 12) because b12 is not sealed by CAUGHT_UP yet.
    assert_eq!(h.stats().pools.p.get(), 11);

    let key_archive = [0xA1; 32];
    write_fill_result(
        &dir,
        &req,
        12,
        None,
        &[(key_archive, OWNER, 5, &[0xAA; 16])],
    );

    let mut asked = poll_until(&mut h, "fill stored at slot 12", |h| {
        h.module.mirror().pools().unwrap().fill_stored() == Some(12)
    });
    // Stored at A=12, but P=11 < 12: L must NOT be set yet.
    assert_eq!(h.file().0, None);
    assert!(h.file().1.contains_key(&key_archive));
    // New entry from fill must wait for a read by key before it is trusted.
    assert!(!h.module.mirror().trusted_at(&[key_archive], b12.1));
    assert!(!h.settled());

    // Now CAUGHT_UP seals b12 -> P reaches 12 -> fill_complete(12) succeeds!
    h.caught_up(T0 + 40);
    assert_eq!(h.file().0, Some(12));
    assert_eq!(
        h.module
            .mirror()
            .pools()
            .unwrap()
            .gap(h.module.mirror().short_at_root()),
        Gap::Complete
    );
    wait_removed(&dir);

    // Module asked GetAccounts for `key_archive`; answering makes it trusted.
    h.tick();
    asked.extend(h.fake.take());
    let (qid, bank) = asked
        .iter()
        .find_map(|s| match s {
            Sent::GetAccounts { id, bank, keys } if keys.contains(&key_archive) => {
                Some((*id, *bank))
            }
            _ => None,
        })
        .expect("fill key must be read by key");
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(qid, bank, &[(key_archive, Some(&[0xAA; 16]))], 0),
    );
    assert!(h.module.mirror().trusted_at(&[key_archive], b12.1));
    assert!(h.settled());
}

/// Rule: higher slot wins between fill and feed. An older feed write after a
/// fill does not overwrite the fill's higher-slot entry; a newer feed write
/// does.
#[test]
fn older_write_after_fill_does_not_overwrite_and_newer_write_wins() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    let (mut h, req) = start_with_fill(&file, &dir, "");
    let b11 = (11, 101);
    let b12 = (12, 102);
    let b13 = (13, 103);

    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 25);
    root_clean_bank(&mut h, b12, b11, T0 + 30);

    // Archive at A=12 holds key A at slot 12 with 16 bytes.
    write_fill_result(&dir, &req, 12, None, &[(A, OWNER, 12, &[0xCC; 16])]);
    let mut asked = poll_until(&mut h, "fill complete at 12", |h| h.file().0 == Some(12));
    assert_eq!(h.file().1.get(&A), Some(&(12, vec![0xCC; 16])));
    h.tick();
    asked.extend(h.fake.take());
    for sent in asked {
        if let Sent::GetAccounts { id, bank, keys } = sent {
            let accts: Vec<_> = keys
                .into_iter()
                .map(|k| (k, Some(&[0xCC; 16][..])))
                .collect();
            h.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &accts, 0));
        }
    }

    // Older write after fill: slot 11 (< 12) with a different length (8 bytes).
    let older = account(A, OWNER, 5, 8);
    h.feed(
        POOL,
        KIND_TX_COMMIT,
        &commit_with(b11, 1, &older, &[0x11; 8]),
    );
    assert_eq!(
        h.file().1.get(&A),
        Some(&(12, vec![0xCC; 16])),
        "older write after fill must not overwrite higher-slot fill entry"
    );

    // Newer write after fill: slot 13 (> 12) with a different length (24 bytes).
    h.event(BankEventKind::Created, b13, b12, T0 + 50);
    let newer = account(A, OWNER, 5, 24);
    h.feed(
        POOL,
        KIND_TX_COMMIT,
        &commit_with(b13, 1, &newer, &[0x22; 24]),
    );
    assert_eq!(
        h.file().1.get(&A),
        Some(&(13, vec![0x22; 24])),
        "newer write after fill must supersede older fill entry"
    );
}

/// Rule: on an equal slot between fill and cache file, the file wins.
#[test]
fn equal_slot_file_wins_over_fill() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    let (mut h, req) = start_with_fill(&file, &dir, "");
    let b11 = (11, 101);
    let b12 = (12, 102);

    // Feed writes A at slot 11 with 8 bytes.
    h.found(b11, 1, A, &[0x44; 8]);
    assert_eq!(h.file().1.get(&A), Some(&(11, vec![0x44; 8])));

    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 25);
    root_clean_bank(&mut h, b12, b11, T0 + 30);

    // Fill result of slot A=12 also has A at the exact same slot 11 with
    // different data (24 bytes). File must win!
    write_fill_result(&dir, &req, 12, None, &[(A, OWNER, 11, &[0x99; 24])]);
    poll_until(&mut h, "fill complete at 12", |h| h.file().0 == Some(12));
    assert_eq!(
        h.file().1.get(&A),
        Some(&(11, vec![0x44; 8])),
        "file must win over fill on equal slot"
    );
}

/// Rule: an account closed before `A` that still appears in a fill result
/// waits for a read by key (never trusted from the file) and leaves the file
/// once the read confirms it absent and the root advances.
#[test]
fn close_before_a_waits_for_read_by_key_and_leaves_file() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    let (mut h, req) = start_with_fill(&file, &dir, "");
    let b11 = (11, 101);
    let b12 = (12, 102);
    let b13 = (13, 103);

    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 25);
    root_clean_bank(&mut h, b12, b11, T0 + 30);

    // `gone` was closed before A=12 (never on feed, missing on validator), but
    // the archive still carried an older storage record of it at slot 6.
    let gone = [0xD1; 32];
    write_fill_result(&dir, &req, 12, None, &[(gone, OWNER, 6, &[0x55; 16])]);
    let mut asked = poll_until(&mut h, "fill complete at 12", |h| h.file().0 == Some(12));
    assert!(h.file().1.contains_key(&gone));
    // Must not be trusted before the read by key.
    assert!(!h.module.mirror().trusted_at(&[gone], b12.1));
    assert!(!h.settled());

    // Answer GetAccounts(gone) with Missing (closed before A).
    h.tick();
    asked.extend(h.fake.take());
    let (qid, bank) = asked
        .iter()
        .find_map(|s| match s {
            Sent::GetAccounts { id, bank, keys } if keys.contains(&gone) => Some((*id, *bank)),
            _ => None,
        })
        .expect("refilled key must be read by key");
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(qid, bank, &[(gone, None)], 0),
    );
    // Next root decides the doubt and removes `gone` from the cache file.
    root_clean_bank(&mut h, b13, b12, T0 + 50);
    h.tick();
    assert!(
        !h.file().1.contains_key(&gone),
        "account closed before A must leave the cache file after read by key"
    );
    assert_eq!(h.file().0, Some(13));
}

/// Rule: an account closed after `A` (already removed from the cache file,
/// then refilled from archive `A`) is closed-then-refilled: it is never
/// trusted as alive, waits for confirmation / root resolution, and leaves the
/// cache file again.
#[test]
fn close_after_a_closed_then_refilled_leaves_file() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    let (mut h, req) = start_with_fill(&file, &dir, "");
    let b11 = (11, 101);
    let b12 = (12, 102);
    let b13 = (13, 103);
    let b14 = (14, 104);
    let b15 = (15, 105);

    // A is alive at slot 11 and rooted at 11.
    h.found(b11, 1, A, &[0x77; 16]);
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 25);
    assert!(h.file().1.contains_key(&A));

    // Archive slot A=12 passes cleanly.
    root_clean_bank(&mut h, b12, b11, T0 + 30);

    // At slot 13 (AFTER A=12), A is closed on the feed and rooted!
    h.event(BankEventKind::Created, b13, b12, T0 + 40);
    let closed = AccountWrite {
        acct_flags: ACCT_CLOSED,
        ..account(A, OWNER, 0, 0)
    };
    h.feed(POOL, KIND_TX_COMMIT, &commit_with(b13, 1, &closed, &[]));
    h.event(BankEventKind::Frozen, b13, b12, T0 + 41);
    h.event(BankEventKind::Rooted, b13, b12, T0 + 42);
    h.caught_up(T0 + 45);
    // Root 14 resolves the doubt from slot 13 -> A is removed from cache!
    root_clean_bank(&mut h, b14, b13, T0 + 50);
    // Answer any doubt read for A if the mirror wants one.
    for sent in h.fake.take() {
        if let Sent::GetAccounts { id, bank, keys } = sent {
            let accts: Vec<_> = keys.into_iter().map(|k| (k, None)).collect();
            h.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &accts, 0));
        }
    }
    h.tick();
    assert!(
        !h.file().1.contains_key(&A),
        "A should be removed from cache after close at 13"
    );

    // Now archive of slot A=12 arrives, containing A from slot 11 (closed-then-refilled!).
    write_fill_result(&dir, &req, 12, None, &[(A, OWNER, 11, &[0x77; 16])]);
    poll_until(&mut h, "fill complete at 12", |h| h.file().0 == Some(14));
    // Closed-then-refilled must never be trusted as alive.
    assert!(!h.module.mirror().trusted_at(&[A], b14.1));

    // Answer any read by key for A with Missing, then advance root to 15.
    for sent in h.fake.take() {
        if let Sent::GetAccounts { id, bank, keys } = sent {
            let accts: Vec<_> = keys.into_iter().map(|k| (k, None)).collect();
            h.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &accts, 0));
        }
    }
    root_clean_bank(&mut h, b15, b14, T0 + 60);
    for sent in h.fake.take() {
        if let Sent::GetAccounts { id, bank, keys } = sent {
            let accts: Vec<_> = keys.into_iter().map(|k| (k, None)).collect();
            h.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &accts, 0));
        }
    }
    h.tick();
    assert!(
        !h.file().1.contains_key(&A),
        "closed-then-refilled entry must leave cache file after root resolution"
    );
    assert_eq!(h.file().0, Some(15));
}

/// Rule: an account closed BETWEEN fill stored (`Step::Stored { slot: A }`)
/// and `P` reaching `A` still completes cleanly when `P` reaches `A` and
/// leaves the cache file once rooted.
#[test]
fn close_between_fill_stored_and_p_reaching_a() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    let (mut h, req) = start_with_fill(&file, &dir, "");
    let b11 = (11, 101);
    let b12 = (12, 102);
    let b13 = (13, 103);
    let b14 = (14, 104);

    // Advance root to 13, but hold back CAUGHT_UP for b12/b13 so P stays at 11!
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 25);
    h.event(BankEventKind::Created, b12, b11, T0 + 30);
    h.event(BankEventKind::Frozen, b12, b11, T0 + 31);
    h.event(BankEventKind::Rooted, b12, b11, T0 + 32);
    h.event(BankEventKind::Created, b13, b12, T0 + 40);
    h.event(BankEventKind::Frozen, b13, b12, T0 + 41);
    h.event(BankEventKind::Rooted, b13, b12, T0 + 42);
    assert_eq!(h.stats().pools.p.get(), 11);

    // Archive of slot A=13 arrives and is stored while P is still 11 (< 13)!
    let k = [0xE1; 32];
    write_fill_result(&dir, &req, 13, None, &[(k, OWNER, 9, &[0x33; 16])]);
    let mut asked = poll_until(&mut h, "fill stored at 13 while P < 13", |h| {
        h.module.mirror().pools().unwrap().fill_stored() == Some(13)
    });
    assert_eq!(h.file().0, None, "L must not move before P reaches A=13");
    assert!(h.file().1.contains_key(&k));

    // NOW, between fill stored and P reaching A=13, k is closed in bank 14!
    h.event(BankEventKind::Created, b14, b13, T0 + 50);
    let closed = AccountWrite {
        acct_flags: ACCT_CLOSED,
        ..account(k, OWNER, 0, 0)
    };
    h.feed(POOL, KIND_TX_COMMIT, &commit_with(b14, 1, &closed, &[]));
    h.event(BankEventKind::Frozen, b14, b13, T0 + 51);
    h.event(BankEventKind::Rooted, b14, b13, T0 + 52);

    // Now CAUGHT_UP arrives -> P reaches 14 (>= A=13) -> fill_complete(13) succeeds!
    h.caught_up(T0 + 60);
    assert_eq!(h.file().0, Some(14));
    wait_removed(&dir);

    // Answer any pending GetAccounts(k) (possibly re-issued on b14 after b13
    // became BankGone when b14 rooted) BEFORE advancing root to b15.
    asked.extend(h.fake.take());
    for _ in 0..3 {
        let mut answered = false;
        for sent in core::mem::take(&mut asked) {
            if let Sent::GetAccounts { id, bank, keys } = sent {
                let accts: Vec<_> = keys.into_iter().map(|key| (key, None)).collect();
                h.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &accts, 0));
                answered = true;
            }
        }
        h.fake.advance(BACKOFF_MIN_NS);
        h.tick();
        asked.extend(h.fake.take());
        if !answered && asked.is_empty() {
            break;
        }
    }
    let b15 = (15, 105);
    root_clean_bank(&mut h, b15, b14, T0 + 70);
    h.tick();
    assert!(
        !h.file().1.contains_key(&k),
        "account closed between fill stored and P reaching A must leave the cache file"
    );
}

/// Rule: when `P` is given up and begins again with a higher `S`, the module
/// calls `intake.need(new_s, has_through)`, invalidating any stored fill below
/// `new_s` and writing a new request for `new_s`.
#[test]
fn p_restart_calls_need_with_new_s_and_invalidates_old_stored_fill() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    let (mut h, req1) = start_with_fill(&file, &dir, "");
    let b11 = (11, 101);
    let b12 = (12, 102);
    let b13 = (13, 103);

    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 25);
    // Bank 12 is created with a truncated write, frozen, rooted, NOT sealed clean!
    h.event(BankEventKind::Created, b12, b11, T0 + 30);
    h.feed(
        POOL,
        KIND_TX_COMMIT,
        &commit_record(b12, 1, None, TX_WRITES_TRUNCATED),
    );
    h.event(BankEventKind::Frozen, b12, b11, T0 + 31);
    h.event(BankEventKind::Rooted, b12, b11, T0 + 32);

    // Fill result of slot A=12 is stored while P is still 11 (< 12).
    write_fill_result(&dir, &req1, 12, None, &[(A, OWNER, 10, &[0x12; 16])]);
    let mut sent = poll_until(&mut h, "fill stored at 12", |h| {
        h.module.mirror().pools().unwrap().fill_stored() == Some(12)
    });
    assert_eq!(h.file().0, None);

    // Trigger NOT_AVAILABLE on GetChangedAccounts for P -> P is given up!
    h.caught_up(T0 + 40);
    sent.extend(h.fake.take());
    let changed_id = sent
        .into_iter()
        .find_map(|s| match s {
            Sent::GetChanged { id, .. } => Some(id),
            _ => None,
        })
        .expect("expected GetChangedAccounts from P");
    let not_avail = listed_reply(changed_id, None, REPLY_NOT_AVAILABLE, b12, &[]);
    h.feed(K, KIND_CHANGED_REPLY, &not_avail);
    assert_eq!(h.stats().pools.p_given_up.get(), 1);
    assert_eq!(h.file().0, None);

    // Advance past slot 12 so the new P begins with S = 14 (> old A = 12).
    h.event(BankEventKind::Created, b13, b12, T0 + 50);
    h.fake.advance(200_000_000);
    h.tick();
    let banks_id = answer_slot_hashes(&mut h)
        .into_iter()
        .find_map(|s| match s {
            Sent::GetBanks(id) => Some(id),
            _ => None,
        })
        .expect("expected new GetBanks for P restart");
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(banks_id, b12, T0 + 55));
    assert_eq!(h.stats().pools.p_begun.get(), 2);
    assert_eq!(h.stats().pools.p.get(), 13);
    assert_eq!(h.stats().pools.p_from.get(), 14);
    // Stored result of slot 12 (< new S=14) was invalidated by `need(14, None)`.
    assert_eq!(h.module.mirror().pools().unwrap().fill_stored(), None);
    let req2 = wait_request(&dir, 14);
    assert_eq!(req2.least_slot, 14);

    // Fulfill the new request at slot 14 and complete!
    h.event(BankEventKind::Frozen, b13, b12, T0 + 60);
    h.event(BankEventKind::Rooted, b13, b12, T0 + 61);
    h.caught_up(T0 + 65);
    let b14 = (14, 104);
    root_clean_bank(&mut h, b14, b13, T0 + 70);
    // Make sure any baseline read from the truncated bank 12 is answered so l_limit clears.
    for _ in 0..5 {
        for sent in h.fake.take() {
            if let Sent::GetAccounts { id, bank, keys } = sent {
                let accts: Vec<_> = keys
                    .into_iter()
                    .map(|k| (k, Some(&[0x12; 16][..])))
                    .collect();
                h.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &accts, 0));
            }
        }
        h.tick();
    }
    let b15 = (15, 105);
    root_clean_bank(&mut h, b15, b14, T0 + 80);

    write_fill_result(&dir, &req2, 14, None, &[(A, OWNER, 14, &[0x34; 16])]);
    poll_until(&mut h, "fill completes after P restart", |h| {
        h.file().0.is_some_and(|l| l >= 14)
    });
    wait_removed(&dir);
}

/// Rule: `NotKept` (when cache file runs out of slots/bytes during fill)
/// withdraws the fill request without moving `L` and without clearing the
/// missing mark, and logs once with what to raise.
#[test]
fn not_kept_cache_full_withdraws_request_without_moving_l_or_clearing_mark() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    // Only 2 entry slots in cache.
    let cfg = [
        format!("owners={}", hex_key(&OWNER)),
        format!("cache={}", file.path().display()),
        "cache_entries=2".to_owned(),
        "cache_bytes=4096".to_owned(),
        "cache_label=test".to_owned(),
        "stats_secs=0".to_owned(),
        format!("cache_fill_dir={}", dir.path().display()),
    ]
    .join("\n");
    let mut h = Harness::new(&cfg);
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.fake.take();
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    let other = answer_slot_hashes(&mut h);
    let p_banks_id = other
        .iter()
        .find_map(|s| match s {
            Sent::GetBanks(id) => Some(*id),
            _ => None,
        })
        .unwrap();
    let b11 = (11, 101);
    let b12 = (12, 102);
    h.event(BankEventKind::Created, b11, ROOT, T0 + 10);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(p_banks_id, ROOT, T0 + 12));
    answer_slot_hashes(&mut h);
    let req = wait_request(&dir, 12);

    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 25);
    root_clean_bank(&mut h, b12, b11, T0 + 30);

    // Fill result has 4 distinct accounts -> exceeds cache_entries=2 -> NotKept!
    let payloads: Vec<[u8; 8]> = (1u8..=4).map(|i| [i; 8]).collect();
    let entries: Vec<(Pubkey, Pubkey, u64, &[u8])> = (1u8..=4)
        .zip(&payloads)
        .map(|(i, data)| ([i; 32], OWNER, 10, &data[..]))
        .collect();
    write_fill_result(&dir, &req, 12, None, &entries);

    poll_until(&mut h, "NotKept after cache full", |h| {
        h.module.mirror().pools().unwrap().is_not_kept()
    });
    wait_removed(&dir);
    assert_eq!(h.file().0, None, "L must not move on NotKept");
    assert!(
        h.module
            .mirror()
            .pools()
            .unwrap()
            .cache()
            .unwrap()
            .entries_missing(),
        "entries_missing mark must remain set on NotKept"
    );
    assert_eq!(
        h.module
            .mirror()
            .pools()
            .unwrap()
            .gap(h.module.mirror().short_at_root()),
        Gap::Incomplete(Incomplete::NotKept)
    );
    // Logged once with what to raise, not repeated on further ticks.
    for _ in 0..5 {
        h.tick();
    }
    let withdrawn_lines = h
        .fake
        .logs()
        .into_iter()
        .filter(|line| line.contains("fill request withdrawn") && line.contains("cache_entries"))
        .count();
    assert_eq!(withdrawn_lines, 1, "withdrawal must be logged exactly once");
}

/// Regression: when production archive intake hits a full
/// `watched` list (`MAX_DISCOVERED`), it must NOT assert/panic on `discover()`;
/// it routes through `not_tracked` / `on_entry_missing` (`NotKept`), sets the
/// missing mark, withdraws the fill request, and leaves `L` unset.
#[test]
fn not_kept_full_watched_list_routes_through_not_tracked_without_panicking() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    // Large enough cache that the cache file itself does not fill up; only the
    // module's `watched` list (MAX_DISCOVERED) fills up.
    let cfg = [
        format!("owners={}", hex_key(&OWNER)),
        format!("cache={}", file.path().display()),
        "cache_entries=70000".to_owned(),
        "cache_bytes=8388608".to_owned(),
        "cache_label=test".to_owned(),
        "stats_secs=0".to_owned(),
        format!("cache_fill_dir={}", dir.path().display()),
    ]
    .join("\n");
    let mut h = Harness::new(&cfg);
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    h.fake.take();
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    let other = answer_slot_hashes(&mut h);
    let p_banks_id = other
        .iter()
        .find_map(|s| match s {
            Sent::GetBanks(id) => Some(*id),
            _ => None,
        })
        .unwrap();
    let b11 = (11, 101);
    let b12 = (12, 102);
    h.event(BankEventKind::Created, b11, ROOT, T0 + 10);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(p_banks_id, ROOT, T0 + 12));
    answer_slot_hashes(&mut h);
    let req = wait_request(&dir, 12);

    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 25);
    root_clean_bank(&mut h, b12, b11, T0 + 30);

    // Write MAX_DISCOVERED + 1 entries into fill.result so intake hits the
    // watched-list cap on the last entry without filling the cache file.
    let total = MAX_DISCOVERED + 1;
    let header = fill_header(&req, 12, None);
    let mut writer = ResultWriter::new(&dir.result_path(), &header).unwrap();
    for i in 0..total {
        let mut key = [0u8; 32];
        key[..8].copy_from_slice(&(i as u64).to_le_bytes());
        writer.entry(&key, &OWNER, 10, 1_000, b"x").unwrap();
    }
    writer.finish().unwrap();

    // Must not panic on `self.discover()`; must transition to NotKept and
    // withdraw the request.
    poll_until(&mut h, "NotKept on watched list overflow", |h| {
        h.module.mirror().pools().unwrap().is_not_kept()
    });
    wait_removed(&dir);
    assert_eq!(h.file().0, None, "L must stay unset on watched overflow");
    assert!(
        h.module
            .mirror()
            .pools()
            .unwrap()
            .cache()
            .unwrap()
            .entries_missing(),
        "entries_missing must be set via not_tracked"
    );
    assert!(h.stats().watch_overflows.get() >= 1);
    assert!(h.logged("fill request withdrawn"));
}

/// Rule: stop/crash between storing `L`, clearing the missing mark, and
/// calling `intake.complete()`.
///
/// 1. Crash AFTER `set_last_complete_slot(L)` and BEFORE `clear_entries_missing`:
///    next start sees `entries_missing = true`, treats gap as `Incomplete(EntriesMissing)`,
///    and asks for a full archive (`has_through = None`), NOT trusting `L`.
/// 2. Crash AFTER `set_last_complete_slot(L)` and `clear_entries_missing`, BEFORE
///    `intake.complete()` removes `fill.request` and `fill.result`:
///    next start opens complete (`L` kept, `entries_missing = false`) and removes
///    the leftover `fill.request` and `fill.result` at once.
#[test]
fn stop_or_crash_between_l_mark_and_complete() {
    // --- Case 1: Crash between storing L and clearing entries_missing ---
    {
        let file = CacheFile::new();
        let dir = FillDir::new();
        // Prepare a cache file in the exact state left by a crash after
        // `set_last_complete_slot(12)` and before `clear_entries_missing()`:
        // L = 12, entries_missing = 1, and leftover fill files present.
        let mut options = Options::new(file.path(), 16, 4096);
        options.label = "test".to_owned();
        options.ledger = Ledger::stated(SHRED_VERSION);
        {
            let mut cache = file::open(&options).cache.unwrap();
            cache.put(&A, &OWNER, 10, &[0xAB; 16]).unwrap();
            cache.note_entry_missing();
            assert!(cache.set_last_complete_slot(12));
            assert!(cache.entries_missing());
            // Crash before `clear_entries_missing()` and `intake.complete()`.
        }
        let stale_req = Request {
            number: 1,
            refused: None,
            shred_version: SHRED_VERSION,
            least_slot: 12,
            has_through: None,
            filter: Filter {
                terms: vec![Term::owner(OWNER)],
            },
        };
        write_request(&dir.request_path(), &stale_req).unwrap();
        write_fill_result(&dir, &stale_req, 12, None, &[(A, OWNER, 10, &[0xAB; 16])]);

        // Next start opens it: must treat gap as Incomplete(EntriesMissing)
        // despite L = 12, and write a new fill request with has_through = None!
        let cfg = cache_config(&file, &format!("cache_fill_dir={}\n", dir.path().display()));
        let mut h = Harness::new(&cfg);
        assert!(h.logged("pool set incomplete (EntriesMissing), l=12"));
        assert_eq!(
            h.module
                .mirror()
                .pools()
                .unwrap()
                .gap(h.module.mirror().short_at_root()),
            Gap::Incomplete(Incomplete::EntriesMissing)
        );
        h.fake.take();
        h.feed(
            RING_STATUS,
            KIND_SUBSCRIPTION_ACTIVE,
            &activation(1, T0 + 1),
        );
        h.fake.take();
        h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, (12, 102), T0 + 2));
        let other = answer_slot_hashes(&mut h);
        let p_banks_id = other
            .iter()
            .find_map(|s| match s {
                Sent::GetBanks(id) => Some(*id),
                _ => None,
            })
            .unwrap();
        h.event(BankEventKind::Created, (13, 103), (12, 102), T0 + 10);
        h.feed(
            K,
            KIND_BANKS_REPLY,
            &banks_reply(p_banks_id, (12, 102), T0 + 12),
        );
        let req = wait_request(&dir, 14);
        assert_eq!(
            req.has_through, None,
            "with entries_missing set, fill request must require a full archive (has_through=None)"
        );
    }

    // --- Case 2: Crash after L and clear_entries_missing, before intake.complete() ---
    {
        let file = CacheFile::new();
        let dir = FillDir::new();
        let mut options = Options::new(file.path(), 16, 4096);
        options.label = "test".to_owned();
        options.ledger = Ledger::stated(SHRED_VERSION);
        {
            let mut cache = file::open(&options).cache.unwrap();
            cache.put(&A, &OWNER, 10, &[0xAB; 16]).unwrap();
            cache.note_entry_missing();
            assert!(cache.set_last_complete_slot(12));
            assert!(cache.clear_entries_missing());
            // Crash before `intake.complete()` removed the files.
        }
        let stale_req = Request {
            number: 1,
            refused: None,
            shred_version: SHRED_VERSION,
            least_slot: 12,
            has_through: None,
            filter: Filter {
                terms: vec![Term::owner(OWNER)],
            },
        };
        write_request(&dir.request_path(), &stale_req).unwrap();
        write_fill_result(&dir, &stale_req, 12, None, &[(A, OWNER, 10, &[0xAB; 16])]);
        assert!(dir.request_path().exists() && dir.result_path().exists());

        // Next start sees a complete file (L = 12, entries_missing = false)
        // and calls Intake::start + Intake::complete() at once to clean up!
        let cfg = cache_config(&file, &format!("cache_fill_dir={}\n", dir.path().display()));
        let h = Harness::new(&cfg);
        assert_eq!(h.file().0, Some(12));
        assert!(
            !h.module
                .mirror()
                .pools()
                .unwrap()
                .cache()
                .unwrap()
                .entries_missing()
        );
        assert_eq!(
            h.module
                .mirror()
                .pools()
                .unwrap()
                .gap(h.module.mirror().short_at_root()),
            Gap::Pending
        );
        wait_removed(&dir);
    }
}

/// Rule: a kept complete file (`L = 10`, `entries_missing = false`) cleans up
/// leftover fill files at start, and if the gap becomes incomplete later
/// (`NOT_AVAILABLE`), starts a fresh `Intake` with `has_through = Some(10)` so
/// an incremental archive from base `<= 10` can complete the fill.
#[test]
fn complete_cache_that_hits_not_available_starts_incremental_fill() {
    let file = CacheFile::new();
    let dir = FillDir::new();
    let mut options = Options::new(file.path(), 16, 4096);
    options.label = "test".to_owned();
    options.ledger = Ledger::stated(SHRED_VERSION);
    {
        let mut cache = file::open(&options).cache.unwrap();
        cache.put(&A, &OWNER, 9, &[0xAA; 8]).unwrap();
        assert!(cache.set_last_complete_slot(10));
    }
    let cfg = cache_config(&file, &format!("cache_fill_dir={}\n", dir.path().display()));
    let mut h = Harness::new(&cfg);
    assert_eq!(h.file().0, Some(10));
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    let mut sent = h.fake.take();
    let b50 = (50, 150);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, b50, T0 + 2));
    sent.extend(h.fake.take());
    // Answer baseline read for A, and answer GetChangedAccounts(FromSlot(10)) with NOT_AVAILABLE!
    let mut changed_id = None;
    for s in sent {
        match s {
            Sent::GetChanged { id, scope, .. } => {
                assert_eq!(scope, ChangedScope::FromSlot(10));
                changed_id = Some(id);
            }
            Sent::GetAccounts { id, bank, keys } => {
                let accts: Vec<_> = keys
                    .into_iter()
                    .map(|k| (k, Some(&[0xAA; 8][..])))
                    .collect();
                h.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &accts, 0));
            }
            _ => {}
        }
    }
    let changed_id = changed_id.expect("expected GetChangedAccounts from L=10");
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(changed_id, None, REPLY_NOT_AVAILABLE, b50, &[]),
    );
    assert_eq!(
        h.module
            .mirror()
            .pools()
            .unwrap()
            .gap(h.module.mirror().short_at_root()),
        Gap::Incomplete(Incomplete::NotAvailable)
    );
    // Now P asks GetBanks and Intake asks SLOT_HASHES.
    let other = answer_slot_hashes(&mut h);
    let p_banks_id = other
        .iter()
        .find_map(|s| match s {
            Sent::GetBanks(id) => Some(*id),
            _ => None,
        })
        .expect("expected GetBanks for P after NOT_AVAILABLE");
    let b51 = (51, 151);
    let b52 = (52, 152);
    h.event(BankEventKind::Created, b51, b50, T0 + 10);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(p_banks_id, b50, T0 + 12));
    answer_slot_hashes(&mut h);
    let req = wait_request(&dir, 52);
    assert_eq!(req.least_slot, 52);
    assert_eq!(
        req.has_through,
        Some(10),
        "clean kept file with L=10 should allow an incremental archive with base <= 10"
    );

    h.event(BankEventKind::Frozen, b51, b50, T0 + 20);
    h.event(BankEventKind::Rooted, b51, b50, T0 + 21);
    h.caught_up(T0 + 25);
    root_clean_bank(&mut h, b52, b51, T0 + 30);

    // Answer with an incremental-only fill result (`since = Some(10)`).
    let b_new = [0xB2; 32];
    write_fill_result(&dir, &req, 52, Some(10), &[(b_new, OWNER, 40, &[0xBB; 16])]);
    poll_until(&mut h, "incremental fill completes at 52", |h| {
        h.file().0 == Some(52)
    });
    assert!(h.file().1.contains_key(&A), "existing key kept");
    assert!(h.file().1.contains_key(&b_new), "incremental key added");
    wait_removed(&dir);
}

/// Helper for P1 regression: an existing cached entry (`A` at slot 10) whose
/// fill update (at slot 50, same owner and length) is refused by a tight cache
/// (`cache_entries` or `cache_bytes` full) must transition to `NotKept`, leave
/// `L` unchanged, keep `entries_missing` set, keep `kept_older`/`refused_new`
/// accurate, and withdraw the fill rather than committing stale data.
fn assert_refused_fill_update_of_existing_key(cache_entries: u64, cache_bytes: u64) {
    let file = CacheFile::new();
    let dir = FillDir::new();
    let mut options = Options::new(file.path(), cache_entries, cache_bytes);
    options.label = "test".to_owned();
    options.ledger = Ledger::stated(SHRED_VERSION);
    {
        let mut cache = file::open(&options).cache.unwrap();
        cache.put(&A, &OWNER, 10, &[0x11; 16]).unwrap();
        assert!(cache.set_last_complete_slot(10));
        assert!(!cache.entries_missing());
    }
    let cfg = [
        format!("owners={}", hex_key(&OWNER)),
        format!("cache={}", file.path().display()),
        format!("cache_entries={cache_entries}"),
        format!("cache_bytes={cache_bytes}"),
        "cache_label=test".to_owned(),
        "stats_secs=0".to_owned(),
        format!("cache_fill_dir={}", dir.path().display()),
    ]
    .join("\n");
    {
        let mut h = Harness::new(&cfg);
        assert_eq!(h.file().0, Some(10));
        h.fake.take();
        h.feed(
            RING_STATUS,
            KIND_SUBSCRIPTION_ACTIVE,
            &activation(1, T0 + 1),
        );
        let mut sent = h.fake.take();
        let b50 = (50, 150);
        h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, b50, T0 + 2));
        sent.extend(h.fake.take());
        let mut changed_id = None;
        for s in sent {
            match s {
                Sent::GetChanged { id, scope, .. } => {
                    assert_eq!(scope, ChangedScope::FromSlot(10));
                    changed_id = Some(id);
                }
                Sent::GetAccounts { id, bank, keys } => {
                    let accts: Vec<_> = keys
                        .into_iter()
                        .map(|k| (k, Some(&[0x11; 16][..])))
                        .collect();
                    h.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &accts, 0));
                }
                _ => {}
            }
        }
        let changed_id = changed_id.expect("expected GetChangedAccounts from L=10");
        h.feed(
            K,
            KIND_CHANGED_REPLY,
            &listed_reply(changed_id, None, REPLY_NOT_AVAILABLE, b50, &[]),
        );
        let other = answer_slot_hashes(&mut h);
        let p_banks_id = other
            .iter()
            .find_map(|s| match s {
                Sent::GetBanks(id) => Some(*id),
                _ => None,
            })
            .expect("expected GetBanks for P after NOT_AVAILABLE");
        let b51 = (51, 151);
        let b52 = (52, 152);
        h.event(BankEventKind::Created, b51, b50, T0 + 10);
        h.feed(K, KIND_BANKS_REPLY, &banks_reply(p_banks_id, b50, T0 + 12));
        answer_slot_hashes(&mut h);
        let req = wait_request(&dir, 52);
        assert_eq!(req.least_slot, 52);
        assert_eq!(req.has_through, Some(10));

        h.event(BankEventKind::Frozen, b51, b50, T0 + 20);
        h.event(BankEventKind::Rooted, b51, b50, T0 + 21);
        h.caught_up(T0 + 25);
        root_clean_bank(&mut h, b52, b51, T0 + 30);

        // Fill updates existing key A (slot 10 -> slot 50, same owner and length,
        // different bytes). Tight cache refuses the replacement copy.
        write_fill_result(&dir, &req, 52, Some(10), &[(A, OWNER, 50, &[0x22; 16])]);

        poll_until(
            &mut h,
            "NotKept (or buggy L=52) on refused fill update",
            |h| h.module.mirror().pools().unwrap().is_not_kept() || h.file().0 == Some(52),
        );
        assert!(
            h.module.mirror().pools().unwrap().is_not_kept(),
            "refused fill update of existing key must trigger NotKept"
        );
        wait_removed(&dir);

        assert_eq!(
            h.file().0,
            Some(10),
            "L must not advance when an existing key's fill update is refused"
        );
        assert_eq!(
            h.file().1.get(&A),
            Some(&(10, vec![0x11; 16])),
            "existing slot-10 entry stays intact when replacement copy is refused"
        );
        let pools = h.module.mirror().pools().unwrap();
        assert_eq!(
            pools.gap(h.module.mirror().short_at_root()),
            Gap::Incomplete(Incomplete::NotKept)
        );
        let cache = pools.cache().unwrap();
        assert!(
            cache.entries_missing(),
            "entries_missing must be set and not cleared after refused fill update"
        );
        assert_eq!(cache.counters().kept_older, 1);
        assert_eq!(cache.counters().full, 1);
        assert_eq!(h.stats().pools.refused_new.get(), 1);
        assert_eq!(h.stats().pools.entries_missing.get(), 1);

        // Withdrawal logged once, not repeated on further ticks.
        for _ in 0..5 {
            h.tick();
        }
        let withdrawn_lines = h
            .fake
            .logs()
            .into_iter()
            .filter(|line| line.contains("fill request withdrawn"))
            .count();
        assert_eq!(withdrawn_lines, 1, "withdrawal must be logged once");
    }

    // Restarting on the same file must see entries_missing=1 and refuse to
    // trust L=10 as complete.
    let h = Harness::new(&cfg);
    assert!(h.logged("pool set incomplete (EntriesMissing), l=10"));
    assert_eq!(
        h.module
            .mirror()
            .pools()
            .unwrap()
            .gap(h.module.mirror().short_at_root()),
        Gap::Incomplete(Incomplete::EntriesMissing)
    );
}

#[test]
fn not_kept_refused_fill_update_of_existing_key_cache_entries_full() {
    // 1 slot total: existing key A occupies the only slot, so updating A fails
    // Cache::put with PutError::Full (0 free slots).
    assert_refused_fill_update_of_existing_key(1, 4096);
}

#[test]
fn not_kept_refused_fill_update_of_existing_key_cache_bytes_full() {
    // 4 free slots, but only 64 bytes (one DATA_STEP range): existing 16-byte
    // entry A consumes the only 64-byte range, so updating A fails Cache::put
    // with PutError::Full (no free byte range for the replacement copy).
    assert_refused_fill_update_of_existing_key(4, 64);
}

/// P1 audit: when `on_read` / `store_read` attempts to update an existing
/// cached entry (e.g. length changed) and `Cache::put` refuses it, the module
/// must mark `entries_missing` + `NotKept`, must NOT release the held key or
/// advance `L`, and must not spam further refusals on subsequent roots.
#[test]
fn not_kept_refused_read_update_of_existing_key_does_not_release_or_advance_l() {
    let file = CacheFile::new();
    let mut options = Options::new(file.path(), 1, 4096);
    options.label = "test".to_owned();
    options.ledger = Ledger::stated(SHRED_VERSION);
    {
        let mut cache = file::open(&options).cache.unwrap();
        cache.put(&A, &OWNER, 10, &[0x11; 16]).unwrap();
        assert!(cache.set_last_complete_slot(10));
    }
    let cfg = [
        format!("owners={}", hex_key(&OWNER)),
        format!("cache={}", file.path().display()),
        "cache_entries=1".to_owned(),
        "cache_bytes=4096".to_owned(),
        "cache_label=test".to_owned(),
        "stats_secs=0".to_owned(),
    ]
    .join("\n");
    let mut h = Harness::new(&cfg);
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    let mut sent = h.fake.take();
    let b12 = (12, 102);
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, b12, T0 + 2));
    sent.extend(h.fake.take());
    let mut changed_id = None;
    let mut read_id = None;
    for s in sent {
        match s {
            Sent::GetChanged { id, scope, .. } => {
                assert_eq!(scope, ChangedScope::FromSlot(10));
                changed_id = Some(id);
            }
            Sent::GetAccounts { id, bank, keys } if bank == b12 && keys == vec![A] => {
                read_id = Some(id);
            }
            _ => {}
        }
    }
    let changed_id = changed_id.expect("expected GetChangedAccounts");
    let read_id = read_id.expect("expected baseline GetAccounts for A");

    // GetChangedAccounts reports A grew from 16 to 32 bytes at slot 12 -> held.
    h.feed(
        K,
        KIND_CHANGED_REPLY,
        &listed_reply(changed_id, Some((b12, CHANGED_ROOTED)), 0, b12, &[(A, 32)]),
    );
    assert_eq!(h.stats().pools.held.get(), 1);

    // Baseline read returns A with 32 bytes -> store_read tries to update A,
    // Cache::put refuses (cache_entries=1, 0 free slots).
    h.feed(
        K,
        KIND_QUERY_REPLY,
        &read_reply(read_id, b12, &[(A, Some(&[0x22; 32]))], 0),
    );
    let pools = h.module.mirror().pools().unwrap();
    assert!(
        pools.is_not_kept(),
        "refused read update must trigger NotKept"
    );
    assert!(
        pools.cache().unwrap().entries_missing(),
        "entries_missing must be set on refused read update"
    );
    assert_eq!(pools.cache().unwrap().counters().kept_older, 1);
    assert_eq!(pools.cache().unwrap().counters().full, 1);
    assert_eq!(h.stats().pools.refused_new.get(), 1);
    assert_eq!(
        h.stats().pools.held.get(),
        1,
        "refused key must not be released"
    );
    assert_eq!(h.file().0, Some(10), "L must not advance");
    assert_eq!(h.file().1.get(&A), Some(&(10, vec![0x11; 16])));

    // Advancing roots must not advance L or spam retries in decide_held.
    let b13 = (13, 103);
    let b14 = (14, 104);
    root_clean_bank(&mut h, b13, b12, T0 + 30);
    root_clean_bank(&mut h, b14, b13, T0 + 50);
    assert_eq!(h.file().0, Some(10));
    let pools = h.module.mirror().pools().unwrap();
    assert_eq!(pools.cache().unwrap().counters().kept_older, 1);
    assert_eq!(pools.cache().unwrap().counters().full, 1);
    assert_eq!(h.stats().pools.refused_new.get(), 1);
}

/// P1 audit: when a live `on_write` attempts to update an existing cached
/// entry (length changed) and `Cache::put` refuses it, the module must mark
/// `entries_missing` + `NotKept` and must NOT advance `L`.
#[test]
fn not_kept_refused_live_write_update_of_existing_key() {
    let file = CacheFile::new();
    let mut options = Options::new(file.path(), 1, 4096);
    options.label = "test".to_owned();
    options.ledger = Ledger::stated(SHRED_VERSION);
    {
        let mut cache = file::open(&options).cache.unwrap();
        cache.put(&A, &OWNER, 10, &[0x11; 16]).unwrap();
        assert!(cache.set_last_complete_slot(10));
    }
    let cfg = [
        format!("owners={}", hex_key(&OWNER)),
        format!("cache={}", file.path().display()),
        "cache_entries=1".to_owned(),
        "cache_bytes=4096".to_owned(),
        "cache_label=test".to_owned(),
        "stats_secs=0".to_owned(),
    ]
    .join("\n");
    let mut h = Harness::new(&cfg);
    h.fake.take();
    h.feed(
        RING_STATUS,
        KIND_SUBSCRIPTION_ACTIVE,
        &activation(1, T0 + 1),
    );
    let mut sent = h.fake.take();
    h.feed(K, KIND_BANKS_REPLY, &banks_reply(1, ROOT, T0 + 2));
    sent.extend(h.fake.take());
    for s in sent {
        match s {
            Sent::GetChanged { id, .. } => {
                h.feed(K, KIND_CHANGED_REPLY, &listed_reply(id, None, 0, ROOT, &[]));
            }
            Sent::GetAccounts { id, bank, keys } => {
                let accts: Vec<_> = keys
                    .into_iter()
                    .map(|k| (k, Some(&[0x11; 16][..])))
                    .collect();
                h.feed(K, KIND_QUERY_REPLY, &read_reply(id, bank, &accts, 0));
            }
            _ => {}
        }
    }
    assert_eq!(h.file().0, Some(10));

    // Live write in bank 11 grows existing key A from 16 to 32 bytes;
    // cache_entries=1 has 0 free slots -> Cache::put refuses.
    let b11 = (11, 101);
    h.event(BankEventKind::Created, b11, ROOT, T0 + 10);
    let grown = account(A, OWNER, 5, 32);
    h.feed(
        POOL,
        KIND_TX_COMMIT,
        &commit_with(b11, 1, &grown, &[0x22; 32]),
    );
    h.event(BankEventKind::Frozen, b11, ROOT, T0 + 20);
    h.event(BankEventKind::Rooted, b11, ROOT, T0 + 21);
    h.caught_up(T0 + 30);

    let pools = h.module.mirror().pools().unwrap();
    assert!(pools.is_not_kept());
    assert!(pools.cache().unwrap().entries_missing());
    assert_eq!(pools.cache().unwrap().counters().kept_older, 1);
    assert_eq!(pools.cache().unwrap().counters().full, 1);
    assert_eq!(h.stats().pools.refused_new.get(), 1);
    assert_eq!(
        h.file().0,
        Some(10),
        "L must not advance after refused write update"
    );
    assert_eq!(h.file().1.get(&A), Some(&(10, vec![0x11; 16])));
}
