//! Cost of one feed callback against the number of accounts held (design 31).
//!
//! The real [`Placeholder`] is driven through [`MevModule::on_record`] with
//! encoded records, behind a real host table. Only the public API is used, so
//! the same file measures any implementation of the mirror.
//!
//! ```text
//! cargo test --release -p mev-placeholder-module --test callback_cost -- \
//!     --ignored --nocapture --test-threads=1 callback_cost
//! ```
//!
//! What is timed is `on_record` alone, one call per sample. Records are
//! encoded, and outcomes are checked, outside the timed window. Every sample
//! is printed as it is taken, before its outcome is checked; nothing is
//! dropped. Times are reported, never asserted: hosts differ.
//!
//! # Workloads
//!
//! Every bank above the root writes [`Shape::touched`] distinct accounts,
//! drawn at random from all accounts held. A window of banks is kept between
//! the root and the tip, as on a live validator. Each account holds
//! [`DATA_LEN`] bytes.
//!
//! Acceptance cases (design 31.3):
//!
//! - `root`: the root moves by one bank; nothing else goes.
//! - `discard`: a leaf bank at the tip that wrote accounts also held at the
//!   root.
//! - `discard_new`: a leaf bank that wrote accounts held nowhere else, which
//!   are therefore dropped. The held count is the one at the call.
//!
//! Extra cases, not comparable with the above:
//!
//! - `extra_root_fork`: as `root`, with a losing fork of as many writes that
//!   the root leaves behind: twice the work.
//! - `extra_root_cold`, `extra_discard_cold`: after [`EVICT_BYTES`] of other
//!   memory were written, so that the mirror is out of the caches.
//! - `extra_late_damage`: a `WRITES_TRUNCATED` record of the root itself.
//!
//! The `same` fixtures are the common case on a real chain: every bank writes
//! the same accounts, so each of them has a version in every bank of the
//! window, and a root moves all the later ones.
//!
//! The `metadata` fixture repeats the cases with the bank sets nearly full:
//! thousands of unrelated forks at the tip, some of them damaged, and a full
//! set of tombstones.
//!
//! The accounts are first written in the root, which is from before the
//! activation, so the module asks for baselines of those it discovers, at
//! most 65,536, and gets them. A later bank that writes an account with all
//! of its data makes a baseline of its own (design 5.6): what such a bank
//! wrote is trusted there, whether the module reads that account or not.
//! That is checked.
//!
//! # Samples and the kernel
//!
//! The longest calls are rare, so the acceptance cases of the plain fixtures
//! have 1,500 samples and those of `same` 1,000. Where `n` is below 1,000 the
//! p99.9 is the maximum. Not every long call is the module's own work: with
//! automatic NUMA balancing the kernel scans and moves the memory from inside
//! the measured thread. The policy of the process is printed. To keep the
//! kernel out, run the test binary under an explicit one
//! (`numactl --membind=all`).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use {
    mev_api::{
        abi::{Config, FEED_VERSION, Host, HostBackend, HostTable, MevModule, Record, Refused},
        account_versions::{AccountState, Version},
        bank_tree::BankState,
        layout::{RING_EVENTS, RING_STATUS},
        wire::{
            AccountWrite, BANK_FROZEN, BankEntry, BankEvent, BankEventKind, BanksReply,
            BanksReplyEncoder, FeedPrefix, Framing, KIND_BANK_EVENT, KIND_BANKS_REPLY,
            KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT, Origin, QueryReply,
            QueryReplyEncoder, QueryRequest, REPLY_FROZEN, SubscriptionActive, TX_WRITES_TRUNCATED,
            TxBody, TxCommit, TxCommitEncoder,
        },
    },
    mev_placeholder_module::{Placeholder, config::hex_key},
    std::{
        collections::{BTreeMap, VecDeque},
        hint::black_box,
        sync::Mutex,
        time::{Duration, Instant},
    },
};

type Pubkey = [u8; 32];
/// `(slot, bank_id)`.
type BankRef = (u64, u64);

const GENERATION: u64 = 7;
/// A pool ring.
const POOL: u32 = 4;
/// The query-response ring.
const K: u32 = 6;
const ROOT: BankRef = (10, 100);
/// The configured owner program: its accounts are discovered and read.
const OWNER: Pubkey = [0x0E; 32];
/// Not configured: its accounts are held but not watched.
const OTHER_OWNER: Pubkey = [0x0F; 32];
const PAYER: Pubkey = [0x50; 32];
/// Data of every account: the size of a token account.
const DATA_LEN: usize = 165;
const WRITES_PER_RECORD: usize = 32;
const BARRIER_NS: u64 = 500;
/// Longest single callback accepted by design 31.3.
const TARGET_NS: u128 = 1_000_000;
/// Memory written before a cold sample.
const EVICT_BYTES: usize = 512 << 20;

// --------------------------------------------------------------------- host

/// Takes every call and remembers the last query of each kind.
#[derive(Default)]
struct Backend {
    banks: Mutex<Option<u64>>,
    accounts: Mutex<Option<(u64, BankRef, Vec<Pubkey>)>>,
}

impl HostBackend for Backend {
    fn inject(&self, _request: &[u8]) -> Result<(), Refused> {
        Err(Refused::Invalid)
    }

    fn subscribe(&self, _body: &[u8]) -> Result<(), Refused> {
        Ok(())
    }

    fn query(&self, kind: u16, request: &[u8]) -> Result<(), Refused> {
        match QueryRequest::parse(kind, request, Framing::Exact).unwrap() {
            QueryRequest::GetBanks(request) => {
                *self.banks.lock().unwrap() = Some(request.query_id);
            }
            QueryRequest::GetAccounts(view) => {
                let keys = view.keys.iter().copied().collect();
                let bank = (view.fixed.bank_slot, view.fixed.bank_id);
                *self.accounts.lock().unwrap() = Some((view.fixed.query_id, bank, keys));
            }
            QueryRequest::GetChangedAccounts(_) => {}
        }
        Ok(())
    }

    fn log(&self, _level: u32, _message: &[u8]) {}
}

// ------------------------------------------------------------------ records

fn encoded(fill: impl FnOnce(&mut [u8]) -> usize) -> Vec<u8> {
    let mut buf = vec![0u8; 64 * 1024];
    let len = fill(&mut buf);
    buf.truncate(len.next_multiple_of(16));
    buf
}

fn prefix(publish_ns: u64, bank: BankRef, commit_seq: u64) -> FeedPrefix {
    FeedPrefix {
        publish_ns,
        slot: bank.0,
        bank_id: bank.1,
        commit_seq,
    }
}

fn account(key: Pubkey, owner: Pubkey, lamports: u64) -> AccountWrite {
    AccountWrite {
        pubkey: key,
        owner,
        lamports,
        data_len: DATA_LEN as u32,
        ..AccountWrite::ZERO
    }
}

/// The data of the write with this `commit_seq`.
fn data(commit_seq: u64) -> [u8; DATA_LEN] {
    [commit_seq.to_le_bytes()[0]; DATA_LEN]
}

fn activation(sub_version: u64) -> Vec<u8> {
    let record = SubscriptionActive {
        prefix: prefix(BARRIER_NS, (0, 0), 0),
        sub_version,
    };
    encoded(|buf| record.encode(buf).unwrap())
}

fn bank_event(kind: BankEventKind, bank: BankRef, parent: BankRef) -> Vec<u8> {
    let record = BankEvent {
        // Every bank is created after the barrier.
        prefix: prefix(BARRIER_NS + bank.1, bank, 0),
        event: kind.to_wire(),
        parent_slot: parent.0,
        parent_bank_id: parent.1,
        ..BankEvent::ZERO
    };
    encoded(|buf| record.encode(buf).unwrap())
}

/// A complete reply that lists only the root.
fn banks_reply(query_id: u64, root: BankRef) -> Vec<u8> {
    let fixed = BanksReply {
        prefix: prefix(BARRIER_NS, (0, 0), 0),
        query_id,
        root_slot: root.0,
        root_bank_id: root.1,
        ..BanksReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = BanksReplyEncoder::new(buf, &fixed).unwrap();
        encoder
            .bank(&BankEntry {
                slot: root.0,
                bank_id: root.1,
                parent_slot: root.0 - 1,
                parent_bank_id: root.1 - 1,
                bank_flags: BANK_FROZEN,
                ..BankEntry::ZERO
            })
            .unwrap();
        encoder.finish().unwrap()
    })
}

fn accounts_reply(query_id: u64, bank: BankRef, keys: &[Pubkey]) -> Vec<u8> {
    let fixed = QueryReply {
        prefix: prefix(BARRIER_NS, bank, 1),
        query_id,
        reply_flags: REPLY_FROZEN,
        ..QueryReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = QueryReplyEncoder::new(buf, &fixed).unwrap();
        for key in keys {
            encoder.account(&account(*key, OWNER, 1), &data(1)).unwrap();
        }
        encoder.finish().unwrap()
    })
}

/// A `TX_COMMIT` writing `keys`; the lamports of each are `commit_seq`.
fn commit(
    bank: BankRef,
    commit_seq: u64,
    owner: Pubkey,
    keys: &[Pubkey],
    truncated: bool,
) -> Vec<u8> {
    let mut tx_flags = Origin::ReplayOrOther.to_wire();
    if truncated {
        tx_flags |= TX_WRITES_TRUNCATED;
    }
    let mut signature = [0u8; 64];
    signature[..8].copy_from_slice(&commit_seq.to_le_bytes());
    let fixed = TxCommit {
        prefix: prefix(BARRIER_NS, bank, commit_seq),
        signature,
        tx_flags,
        ..TxCommit::ZERO
    };
    let body = TxBody {
        num_signers: 1,
        num_static_keys: (keys.len() + 1) as u16,
        ..TxBody::ZERO
    };
    encoded(|buf| {
        let mut encoder = TxCommitEncoder::new(buf, &fixed).unwrap();
        encoder
            .body(&body, |body| {
                body.key(&PAYER, true)?;
                for key in keys {
                    body.key(key, true)?;
                }
                Ok(())
            })
            .unwrap();
        for key in keys {
            encoder
                .write(&account(*key, owner, commit_seq), &data(commit_seq))
                .unwrap();
        }
        encoder.finish().unwrap()
    })
}

// ------------------------------------------------------------------ fixture

/// SplitMix64: fixed sequences without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn key(&mut self) -> Pubkey {
        let mut key = [0u8; 32];
        for chunk in key.as_chunks_mut::<8>().0 {
            *chunk = self.next().to_le_bytes();
        }
        key
    }
}

#[derive(Clone, Copy, Debug)]
struct Shape {
    label: &'static str,
    /// Accounts held at every measured call.
    held: usize,
    /// Distinct accounts written per bank.
    touched: usize,
    /// Banks between the root and the tip.
    window: usize,
    /// Every bank writes the same accounts.
    same: bool,
    /// Times that the fixture is built and run; its samples are put together.
    rounds: usize,
    /// Samples per acceptance case and round.
    trials: usize,
    /// Samples per extra case; 0 skips the cold ones.
    extra: usize,
    cold: usize,
    /// Discarded banks remembered before anything else happens.
    tombstones: usize,
    /// Unrelated banks at the tip, one write each...
    tip_forks: usize,
    /// ...and how many of those have `WRITES_TRUNCATED`.
    damaged_forks: usize,
}

/// A bank above the root and what it wrote: `(key index, commit_seq)`.
struct Written {
    bank: BankRef,
    writes: Vec<(usize, u64)>,
}

struct Sample {
    case: &'static str,
    elapsed: Duration,
}

struct Fixture {
    shape: Shape,
    host: &'static HostTable<Backend>,
    module: Placeholder,
    ring_seq: BTreeMap<u32, u64>,
    commit_seq: u64,
    next_id: u64,
    rng: Rng,
    keys: Vec<Pubkey>,
    /// Key indices, reshuffled in part for every draw.
    draw: Vec<usize>,
    index: BTreeMap<Pubkey, usize>,
    /// The keys that the module read, and from which bank.
    read: Vec<(usize, BankRef)>,
    root: BankRef,
    /// Oldest first; the last one is the tip.
    chain: VecDeque<Written>,
    samples: Vec<Sample>,
    /// Longest callback per kind outside the samples, growth included.
    setup_max: BTreeMap<u16, Duration>,
    evict: Vec<u64>,
}

impl Fixture {
    fn new(shape: Shape, seed: u64) -> Self {
        let host = HostTable::leak(Backend::default(), GENERATION, [9; 32], FEED_VERSION, 0);
        let config = format!("owners={}\nstats_secs=0\n", hex_key(&OWNER));
        // SAFETY: the table is complete and leaked.
        let handle = unsafe { Host::from_raw(host.as_ptr()) }.unwrap();
        let config = Config::parse(config.as_bytes()).unwrap();
        let module = Placeholder::with_source(handle, config, None).unwrap();
        let mut fixture = Self {
            shape,
            host,
            module,
            ring_seq: BTreeMap::new(),
            commit_seq: 1,
            next_id: ROOT.1,
            rng: Rng(seed),
            keys: Vec::new(),
            draw: Vec::new(),
            index: BTreeMap::new(),
            read: Vec::new(),
            root: ROOT,
            chain: VecDeque::new(),
            samples: Vec::new(),
            setup_max: BTreeMap::new(),
            evict: if shape.cold == 0 {
                Vec::new()
            } else {
                vec![1; EVICT_BYTES / 8]
            },
        };
        fixture.feed(RING_STATUS, KIND_SUBSCRIPTION_ACTIVE, &activation(1));
        let query = host.backend().banks.lock().unwrap().take().unwrap();
        fixture.feed(K, KIND_BANKS_REPLY, &banks_reply(query, ROOT));
        assert!(fixture.module.mirror().is_settled());
        fixture
    }

    /// One callback, timed alone.
    fn call(&mut self, ring_id: u32, kind: u16, payload: &[u8]) -> Duration {
        let seq = self.ring_seq.entry(ring_id).or_insert(0);
        *seq += 1;
        let record = Record {
            kind,
            flags: 0,
            seq: *seq,
            ring_id,
            payload,
        };
        let started = Instant::now();
        self.module.on_record(black_box(record));
        started.elapsed()
    }

    /// One callback outside the samples.
    fn feed(&mut self, ring_id: u32, kind: u16, payload: &[u8]) {
        let elapsed = self.call(ring_id, kind, payload);
        let max = self.setup_max.entry(kind).or_default();
        *max = (*max).max(elapsed);
    }

    /// A measured callback: printed at once.
    fn sample(&mut self, case: &'static str, ring_id: u32, kind: u16, payload: &[u8]) {
        assert_eq!(self.held(), self.shape.held, "{case}");
        let banks = self.module.mirror().tree().len();
        let elapsed = self.call(ring_id, kind, payload);
        let trial = self.samples.iter().filter(|s| s.case == case).count();
        println!(
            "CALLBACK_COST sample fixture={} case={case} held={} touched={} banks={banks} \
             trial={trial} ns={}",
            self.shape.label,
            self.shape.held,
            self.shape.touched,
            elapsed.as_nanos(),
        );
        self.samples.push(Sample { case, elapsed });
    }

    fn held(&self) -> usize {
        self.module.mirror().versions().len()
    }

    fn event(&mut self, kind: BankEventKind, bank: BankRef, parent: BankRef) {
        self.feed(
            RING_EVENTS,
            KIND_BANK_EVENT,
            &bank_event(kind, bank, parent),
        );
    }

    /// Answers the module's account queries until it asks no more.
    fn answer(&mut self) {
        loop {
            let query = self.host.backend().accounts.lock().unwrap().take();
            let Some((id, bank, keys)) = query else {
                return;
            };
            self.read
                .extend(keys.iter().map(|key| (self.index[key], bank)));
            self.feed(K, KIND_QUERY_REPLY, &accounts_reply(id, bank, &keys));
        }
    }

    /// An even id; the odd one below it is free for a sibling.
    fn next_bank(&mut self, slot: u64) -> BankRef {
        self.next_id += 2;
        (slot, self.next_id)
    }

    /// Writes `keys` in `bank`; returns the `commit_seq` of each.
    fn write(&mut self, bank: BankRef, owner: Pubkey, keys: &[Pubkey]) -> Vec<u64> {
        let mut seqs = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(WRITES_PER_RECORD) {
            self.commit_seq += 1;
            let payload = commit(bank, self.commit_seq, owner, chunk, false);
            self.feed(POOL, KIND_TX_COMMIT, &payload);
            seqs.resize(seqs.len() + chunk.len(), self.commit_seq);
            self.answer();
        }
        seqs
    }

    /// Nothing is asked for or to be asked for now. Not "settled": the
    /// damaged forks at the tip owe a read at their slot, which the root
    /// does not reach here.
    fn is_idle(&self) -> bool {
        self.module.mirror().trusted_at(&[], self.root.1)
    }

    /// Adds accounts, written at the root, until `total` are held.
    fn populate(&mut self, total: usize) {
        let first = self.keys.len();
        for index in first..total {
            let key = self.rng.key();
            assert_eq!(self.index.insert(key, index), None);
            self.keys.push(key);
            self.draw.push(index);
        }
        let keys = self.keys[first..].to_vec();
        self.write(self.root, OWNER, &keys);
        assert_eq!(self.held(), total);
        assert!(self.is_idle());
    }

    /// `count` distinct held accounts, uniformly; with [`Shape::same`] those
    /// of the first bank again.
    fn pick(&mut self, count: usize) -> Vec<usize> {
        if !self.shape.same || self.chain.is_empty() {
            for at in 0..count {
                let other = at + self.rng.below(self.draw.len() - at);
                self.draw.swap(at, other);
            }
        }
        self.draw[..count].to_vec()
    }

    /// A bank on `parent` that writes held accounts.
    fn bank_with_writes(&mut self, bank: BankRef, parent: BankRef) -> Written {
        self.event(BankEventKind::Created, bank, parent);
        let picked = self.pick(self.shape.touched);
        let keys: Vec<Pubkey> = picked.iter().map(|index| self.keys[*index]).collect();
        let seqs = self.write(bank, OWNER, &keys);
        Written {
            bank,
            writes: picked.into_iter().zip(seqs).collect(),
        }
    }

    fn tip(&self) -> BankRef {
        self.chain.back().map_or(self.root, |written| written.bank)
    }

    fn extend_chain(&mut self) {
        let parent = self.tip();
        let bank = self.next_bank(parent.0 + 1);
        let written = self.bank_with_writes(bank, parent);
        self.event(BankEventKind::Frozen, bank, parent);
        self.chain.push_back(written);
    }

    fn version_at(&self, index: usize, bank: u64) -> (Option<Version>, bool) {
        let mirror = self.module.mirror();
        let resolved = mirror
            .versions()
            .resolve(mirror.tree(), &self.keys[index], bank);
        (resolved.version.cloned(), resolved.trusted)
    }

    /// Every write of `written` is what resolves at `at`, and is trusted.
    fn check_written(&self, written: &Written, at: u64) {
        for (index, seq) in written.writes.iter().copied() {
            let (version, trusted) = self.version_at(index, at);
            let version = version.unwrap();
            assert_eq!((version.slot, version.bank_id), written.bank);
            assert_eq!(version.commit_seq, seq);
            assert_eq!(
                version.state,
                AccountState::Present {
                    lamports: seq,
                    owner: OWNER,
                    executable: false,
                    data_len: DATA_LEN as u32,
                    data: Some(data(seq).to_vec()),
                }
            );
            assert!(trusted, "account {index}");
        }
    }

    fn check_gone(&self, bank: BankRef, writes: &[(usize, u64)]) {
        assert_eq!(
            self.module.mirror().tree().state(bank.1),
            BankState::Removed
        );
        for (index, _) in writes {
            assert_eq!(self.version_at(*index, bank.1), (None, false));
        }
    }

    /// Overwrites other memory, so that the module's is out of the caches.
    fn evict_caches(&mut self) {
        for word in self.evict.iter_mut().step_by(8) {
            *word = word.wrapping_add(1);
        }
        black_box(&mut self.evict);
    }

    /// Roots the oldest bank above the root, with a losing sibling of it if
    /// `fork`.
    fn root_case(&mut self, case: &'static str, trial: usize, fork: bool, cold: bool) {
        self.extend_chain();
        let next = self.chain[0].bank;
        let sibling = fork.then(|| {
            // With an id below and above the winner's, in turn.
            let bank = if trial.is_multiple_of(2) {
                (next.0, next.1 - 1)
            } else {
                self.next_bank(next.0)
            };
            self.bank_with_writes(bank, self.root)
        });
        let payload = bank_event(BankEventKind::Rooted, next, (0, 0));
        if cold {
            self.evict_caches();
        }
        self.sample(case, RING_EVENTS, KIND_BANK_EVENT, &payload);

        let rooted = self.chain.pop_front().unwrap();
        self.root = rooted.bank;
        assert_eq!(self.module.mirror().tree().root(), Some(rooted.bank.1));
        assert_eq!(self.held(), self.shape.held);
        self.check_written(&rooted, rooted.bank.1);
        if let Some(sibling) = sibling {
            self.check_gone(sibling.bank, &sibling.writes);
        }
        // The banks above keep what they wrote.
        let tip = self.chain.back().unwrap();
        self.check_written(tip, tip.bank.1);
    }

    /// Discards a leaf at the tip that wrote accounts also held below.
    fn discard_case(&mut self, case: &'static str, cold: bool) {
        let parent = self.tip();
        let bank = self.next_bank(parent.0 + 1);
        let written = self.bank_with_writes(bank, parent);
        self.check_written(&written, bank.1);
        let below: Vec<_> = written
            .writes
            .iter()
            .map(|(index, _)| self.version_at(*index, parent.1))
            .collect();
        let payload = bank_event(BankEventKind::Discarded, bank, (0, 0));
        if cold {
            self.evict_caches();
        }
        self.sample(case, RING_EVENTS, KIND_BANK_EVENT, &payload);

        assert_eq!(self.held(), self.shape.held);
        self.check_gone(bank, &written.writes);
        for ((index, _), before) in written.writes.iter().zip(below) {
            assert_eq!(self.version_at(*index, parent.1), before);
        }
    }

    /// Discards a leaf at the tip whose accounts are held nowhere else.
    fn discard_new_case(&mut self, case: &'static str) {
        let base = self.held();
        let parent = self.tip();
        let bank = self.next_bank(parent.0 + 1);
        self.event(BankEventKind::Created, bank, parent);
        let keys: Vec<Pubkey> = (0..self.shape.touched).map(|_| self.rng.key()).collect();
        self.write(bank, OTHER_OWNER, &keys);
        {
            let mirror = self.module.mirror();
            for key in &keys {
                let resolved = mirror.versions().resolve(mirror.tree(), key, bank.1);
                assert_eq!(resolved.version.unwrap().bank_id, bank.1);
            }
        }
        let payload = bank_event(BankEventKind::Discarded, bank, (0, 0));
        self.sample(case, RING_EVENTS, KIND_BANK_EVENT, &payload);

        assert_eq!(self.held(), base);
        self.check_gone(bank, &[]);
    }

    /// Records of the root that lost writes: every carried baseline goes.
    /// The first one finds them all standing. An account that a bank above
    /// the root wrote in full, or that was read there, keeps its trust from
    /// there on: that is a baseline of its own (design 5.6), whatever the
    /// root lost.
    fn late_damage_case(&mut self, case: &'static str, trials: usize) {
        for _ in 0..trials {
            self.commit_seq += 1;
            let payload = commit(self.root, self.commit_seq, OWNER, &[], true);
            // The module then asks for every baseline again; it gets none.
            self.sample(case, POOL, KIND_TX_COMMIT, &payload);
        }
        let tip = self.tip().1;
        let mut rewritten = vec![false; self.keys.len()];
        for (index, _) in self.chain.iter().flat_map(|written| &written.writes) {
            rewritten[*index] = true;
        }
        for (index, bank) in &self.read {
            rewritten[*index] |= bank.0 > self.root.0;
        }
        assert!(rewritten.contains(&false) && rewritten.contains(&true));
        assert_eq!(rewritten.len(), self.keys.len());
        for (index, rewritten) in rewritten.into_iter().enumerate() {
            let (version, trusted) = self.version_at(index, tip);
            assert!(version.is_some(), "account {index}");
            assert_eq!(trusted, rewritten, "account {index}");
        }
    }

    /// Nearly full bank sets that no measured call concerns.
    fn fill_tombstones(&mut self) {
        for _ in 0..self.shape.tombstones {
            let bank = self.next_bank(ROOT.0 + 1);
            self.event(BankEventKind::Discarded, bank, (0, 0));
        }
    }

    fn fill_tip_forks(&mut self) {
        let parent = self.tip();
        for fork in 0..self.shape.tip_forks {
            let bank = self.next_bank(parent.0 + 1);
            self.event(BankEventKind::Created, bank, parent);
            let key = self.keys[self.draw[fork % self.draw.len()]];
            self.commit_seq += 1;
            let truncated = fork < self.shape.damaged_forks;
            let payload = commit(bank, self.commit_seq, OWNER, &[key], truncated);
            self.feed(POOL, KIND_TX_COMMIT, &payload);
        }
    }

    fn run(mut self) -> Vec<(&'static str, Vec<u128>)> {
        let shape = self.shape;
        self.fill_tombstones();
        // Room for the accounts that only a discarded bank holds.
        self.populate(shape.held - shape.touched);
        for _ in 0..shape.window {
            self.extend_chain();
        }
        if shape.tombstones != 0 {
            // The root passes the slot of the tombstones, so that evicting
            // them costs no trust.
            self.extend_chain();
            let bank = self.chain.pop_front().unwrap().bank;
            self.event(BankEventKind::Rooted, bank, (0, 0));
            self.root = bank;
        }
        self.fill_tip_forks();
        for _ in 0..shape.trials {
            self.discard_new_case("discard_new");
        }
        self.populate(shape.held);
        for trial in 0..shape.trials {
            self.root_case("root", trial, false, false);
        }
        for _ in 0..shape.trials {
            self.discard_case("discard", false);
        }
        for trial in 0..shape.extra {
            self.root_case("extra_root_fork", trial, true, false);
        }
        for trial in 0..shape.cold {
            self.root_case("extra_root_cold", trial, false, true);
        }
        for _ in 0..shape.cold {
            self.discard_case("extra_discard_cold", true);
        }
        assert!(self.is_idle());
        let mirror = self.module.mirror();
        assert_eq!(mirror.tree().len(), 1 + shape.window + shape.tip_forks);
        self.late_damage_case("extra_late_damage", shape.extra);

        let stats = self.module.stats();
        assert_eq!(stats.parse_errors.get(), 0);
        assert_eq!(stats.commit_seq_regressions.get(), 0);
        let versions = self.module.mirror().versions().stats();
        assert_eq!(
            (
                versions.duplicate_seq,
                versions.reordered,
                versions.stale_writes,
                versions.overflows
            ),
            (0, 0, 0, 0)
        );
        println!(
            "CALLBACK_COST fixture={} held={} window={} read={} tombstones={} tip_forks={} \
             damaged_forks={}",
            shape.label,
            shape.held,
            shape.window,
            self.read.len(),
            shape.tombstones,
            shape.tip_forks,
            shape.damaged_forks,
        );
        for (kind, max) in &self.setup_max {
            println!(
                "CALLBACK_COST setup_max fixture={} held={} kind={kind} ns={}",
                shape.label,
                shape.held,
                max.as_nanos()
            );
        }
        let mut cases = Vec::new();
        for sample in &self.samples {
            add(&mut cases, sample.case, &[sample.elapsed.as_nanos()]);
        }
        cases
    }
}

fn add(cases: &mut Vec<(&'static str, Vec<u128>)>, case: &'static str, ns: &[u128]) {
    match cases.iter_mut().find(|(known, _)| *known == case) {
        Some((_, all)) => all.extend(ns),
        None => cases.push((case, ns.to_vec())),
    }
}

/// The memory policy of this process, as the kernel shows it for the heap.
fn heap_policy() -> String {
    std::fs::read_to_string("/proc/self/numa_maps")
        .ok()
        .and_then(|maps| {
            let heap = maps.lines().find(|line| line.contains(" heap"))?;
            heap.split(' ').nth(1).map(str::to_owned)
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Runs the fixtures and prints one summary line per case.
fn report(shapes: &[Shape]) {
    let mut results = Vec::new();
    for (index, shape) in shapes.iter().enumerate() {
        let mut cases = Vec::new();
        for round in 0..shape.rounds {
            let seed = 0x5EED_0031 + index as u64 + ((round as u64) << 32);
            for (case, ns) in Fixture::new(*shape, seed).run() {
                add(&mut cases, case, &ns);
            }
        }
        results.extend(cases.into_iter().map(|(case, all)| (*shape, case, all)));
    }
    let policy = heap_policy();
    for (shape, case, mut all) in results {
        all.sort_unstable();
        let max = all[all.len() - 1];
        // The smallest sample that `share` per mille of them do not exceed.
        let quantile = |share: usize| all[(all.len() * share).div_ceil(1_000) - 1];
        let verdict = match (case.starts_with("extra_"), max <= TARGET_NS) {
            (true, _) => "extra",
            (false, true) => "within_1ms",
            (false, false) => "OVER_1MS",
        };
        println!(
            "CALLBACK_COST summary fixture={} case={case} held={} touched={} window={} \
             policy={policy} n={} min_ns={} median_ns={} p99_ns={} p999_ns={} max_ns={max} \
             over_1ms={} {verdict}",
            shape.label,
            shape.held,
            shape.touched,
            shape.window,
            all.len(),
            all[0],
            quantile(500),
            quantile(990),
            quantile(999),
            all.iter().filter(|ns| **ns > TARGET_NS).count(),
        );
    }
}

const FULL: Shape = Shape {
    label: "plain",
    held: 0,
    touched: 2_000,
    window: 32,
    same: false,
    rounds: 1,
    trials: 1_500,
    extra: 300,
    cold: 50,
    tombstones: 0,
    tip_forks: 0,
    damaged_forks: 0,
};

#[test]
#[ignore = "a measurement: run alone, in release"]
fn callback_cost() {
    println!(
        "CALLBACK_COST start debug_assertions={} data_len={DATA_LEN} evict_bytes={EVICT_BYTES} \
         policy={}",
        cfg!(debug_assertions),
        heap_policy()
    );
    // With 60 banks, the new tip and a losing fork, an account has 62 versions
    // of the 64 that fit.
    let same = |window| Shape {
        label: "same",
        held: 262_144,
        window,
        same: true,
        trials: 1_000,
        extra: 1_000,
        cold: 0,
        ..FULL
    };
    report(&[
        Shape {
            held: 8_192,
            ..FULL
        },
        Shape {
            held: 65_536,
            ..FULL
        },
        Shape {
            held: 262_144,
            ..FULL
        },
        // The set bounds are 4096 banks, 4096 tombstones and 1024 damaged
        // banks. The forks hang off the first tip, which the 26 roots of a
        // round (window 32) do not reach.
        Shape {
            label: "metadata",
            held: 8_192,
            rounds: 40,
            trials: 14,
            extra: 12,
            cold: 0,
            tombstones: 4_096,
            tip_forks: 3_900,
            damaged_forks: 1_000,
            ..FULL
        },
        same(8),
        same(32),
        same(60),
    ]);
}

/// The fixture itself, small: keeps it working where it is not measured.
#[test]
fn the_cost_fixture_checks_its_outcomes() {
    let small = Shape {
        label: "small",
        held: 512,
        touched: 64,
        window: 5,
        trials: 2,
        extra: 2,
        cold: 0,
        ..FULL
    };
    report(&[
        small,
        Shape {
            label: "small_same",
            window: 60,
            same: true,
            rounds: 2,
            ..small
        },
        Shape {
            label: "small_metadata",
            tombstones: 40,
            tip_forks: 50,
            damaged_forks: 10,
            ..small
        },
    ]);
}
