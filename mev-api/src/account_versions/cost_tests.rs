//! What a change costs and what is kept for it (design 31.2). Steps are
//! counted, not time: they have to be the same however much is held that the
//! change does not concern. `differential` checks the results.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    super::{
        marks::Marks,
        slab::Slab,
        versions::{HeldVersion, Versions},
        *,
    },
    crate::{
        bank_tree::tests::{created, lifecycle},
        wire::{
            ACCT_CLOSED, ACCT_DATA_TRUNCATED, AccountWrite, BankEvent, BankEventKind, Framing,
            QueryReply, QueryReplyEncoder, REPLY_FROZEN, encode_account_write,
        },
    },
};

/// `(slot, bank_id)`.
type BankRef = (u64, u64);

const ROOT: BankRef = (100, 10);

fn key(n: u64) -> Pubkey {
    let mut key = [0x5A; 32];
    key[..8].copy_from_slice(&n.to_le_bytes());
    key
}

fn account(key: Pubkey) -> AccountWrite {
    AccountWrite {
        pubkey: key,
        lamports: 1,
        ..AccountWrite::ZERO
    }
}

fn prefix((slot, bank_id): BankRef, commit_seq: u64) -> FeedPrefix {
    FeedPrefix {
        publish_ns: 1_000,
        slot,
        bank_id,
        commit_seq,
    }
}

struct Rig {
    tree: BankTree,
    versions: AccountVersions,
    seq: u64,
}

impl Rig {
    fn new(max_accounts: usize) -> Self {
        Self::with_limits(VersionLimits {
            max_accounts,
            ..VersionLimits::default()
        })
    }

    fn with_limits(limits: VersionLimits) -> Self {
        let mut rig = Self {
            tree: BankTree::new(),
            versions: AccountVersions::with_limits(limits),
            seq: 0,
        };
        rig.event(&lifecycle(BankEventKind::Rooted, ROOT));
        rig.versions.on_subscribe_sent(1, &[]);
        assert!(rig.versions.on_subscription_active(&SubscriptionActive {
            prefix: prefix((0, 0), 0),
            sub_version: 1,
        }));
        rig
    }

    fn event(&mut self, event: &BankEvent) {
        self.versions
            .apply(&mut self.tree, &FeedRecord::BankEvent(*event), None);
    }

    fn create(&mut self, bank: BankRef, parent: BankRef) {
        self.event(&created(bank, parent, 2_000));
    }

    fn root(&mut self, bank: BankRef) {
        self.event(&lifecycle(BankEventKind::Rooted, bank));
    }

    fn discard(&mut self, bank: BankRef) {
        self.event(&lifecycle(BankEventKind::Discarded, bank));
    }

    fn write(&mut self, bank: BankRef, n: u64) {
        self.seq += 1;
        let mut buf = [0u8; 512];
        let prefix = prefix(bank, self.seq);
        let len = encode_account_write(&mut buf, &prefix, &account(key(n)), b"").unwrap();
        let record = AccountWriteRecord::parse(&buf[..len], Framing::Exact).unwrap();
        self.versions.on_account_write(&self.tree, &record);
    }

    /// An exact read of one account.
    fn read(&mut self, bank: BankRef, n: u64) {
        assert_eq!(self.query(bank, n), 1);
    }

    /// The same; returns how many baselines were installed.
    fn query(&mut self, bank: BankRef, n: u64) -> usize {
        self.seq += 1;
        self.versions
            .begin_query(self.seq, Some(bank), &[key(n)])
            .unwrap();
        let mut buf = [0u8; 1024];
        let fixed = QueryReply {
            prefix: prefix(bank, self.seq),
            query_id: self.seq,
            reply_flags: REPLY_FROZEN,
            ..QueryReply::ZERO
        };
        let mut encoder = QueryReplyEncoder::new(&mut buf, &fixed).unwrap();
        encoder.account(&account(key(n)), b"").unwrap();
        let len = encoder.finish().unwrap();
        let view = QueryReplyView::parse(&buf[..len], Framing::Exact).unwrap();
        match self.versions.on_query_reply(&self.tree, &view) {
            QueryOutcome::Complete { baselines, .. } => baselines,
            outcome => panic!("{outcome:?}"),
        }
    }

    fn steps(&mut self, what: impl FnOnce(&mut Self)) -> u64 {
        self.versions.take_steps();
        what(self);
        self.versions.take_steps()
    }

    /// Whether the base of an account counts as carried or exact.
    fn anchored(&self, n: u64) -> bool {
        let account = self.versions.store.account(&key(n)).unwrap();
        self.versions
            .anchors
            .effective(account.anchor)
            .is_some_and(|anchor| anchor.valid(self.versions.provenance(), self.versions.losses))
    }
}

#[derive(Clone, Copy)]
struct Load {
    held: u64,
    max_accounts: usize,
    /// Accounts that each bank under test writes...
    written: u64,
    /// ...one out of so many.
    stride: u64,
    /// Accounts read at the root: the first ones.
    read: u64,
}

impl Load {
    /// 40 accounts for each bank, spread over all that are held.
    fn quick(held: u64) -> Self {
        Self {
            held,
            max_accounts: 100_000,
            written: 40,
            stride: held / 40,
            read: 8,
        }
    }

    /// The load of design 31.3, with the default limit, which the largest
    /// one reaches. Whatever the size, the accounts written are the same in
    /// all that could count: each has a version in an unknown bank too, as
    /// the stride is a multiple of 4, and the first alone was read.
    fn full(held: u64) -> Self {
        let written = 2_000;
        Self {
            held,
            max_accounts: VersionLimits::default().max_accounts,
            written,
            stride: held / written / 4 * 4,
            read: 4,
        }
    }
}

/// The steps of each kind of change with many accounts held, one in four
/// with a version in an unknown bank of its own besides.
fn steps_with(load: Load) -> Vec<(&'static str, u64)> {
    let Load { held, written, .. } = load;
    assert!(load.stride > 0 && (written - 1) * load.stride < held);
    let mut rig = Rig::new(load.max_accounts);
    for n in 0..held {
        rig.write(ROOT, n);
        if n % 4 == 0 {
            rig.write((10_000 + n % 9, 1_000_000 + n), n);
        }
    }
    for n in 0..load.read {
        rig.read(ROOT, n);
    }
    let banks: [BankRef; 4] = [(101, 11), (102, 12), (102, 13), (103, 14)];
    for (at, bank) in banks.into_iter().enumerate() {
        rig.create(bank, if at == 0 { ROOT } else { banks[0] });
        for n in 0..written {
            // Accounts that are held, all over them.
            rig.write(bank, n * load.stride);
        }
    }
    for n in 0..written {
        let account = rig.versions.store.account(&key(n * load.stride)).unwrap();
        assert!(banks.iter().all(|bank| account.version(bank.1).is_some()));
    }
    let held = held as usize;
    assert_eq!(rig.versions.len(), held, "accounts held");
    assert_eq!(rig.versions.stats().overflows, 0);

    let mut steps = vec![("root", rig.steps(|rig| rig.root((101, 11))))];
    assert!(rig.anchored(1), "not written, so carried");
    steps.push(("discard", rig.steps(|rig| rig.discard((102, 12)))));
    steps.push(("root past a fork", rig.steps(|rig| rig.root((102, 13)))));
    steps.push((
        "discard of nothing",
        rig.steps(|rig| rig.discard((900, 900))),
    ));
    steps.push((
        "late damage",
        rig.steps(|rig| rig.versions.damage_bank(&rig.tree, 13, 102)),
    ));
    assert!(!rig.anchored(1));
    steps.push((
        "purge again",
        rig.steps(|rig| rig.versions.purge(&rig.tree)),
    ));
    // The tree changes more than once without the mirror.
    for id in [901, 902] {
        rig.tree
            .on_event(&lifecycle(BankEventKind::Discarded, (900, id)));
    }
    steps.push((
        "purge after unseen changes",
        rig.steps(|rig| rig.versions.purge(&rig.tree)),
    ));
    let mut other = BankTree::new();
    other.on_event(&lifecycle(BankEventKind::Rooted, (102, 13)));
    other.on_event(&lifecycle(BankEventKind::Discarded, (903, 903)));
    steps.push((
        "purge with another tree",
        rig.steps(|rig| rig.versions.purge(&other)),
    ));
    steps.push((
        "root reported directly",
        rig.steps(|rig| {
            let advance = RootAdvance {
                path: vec![(5_000, 3_000), (5_001, 3_000)],
                connected: false,
            };
            rig.versions.on_root(&rig.tree, &advance);
        }),
    ));
    assert_eq!(rig.versions.len(), held);
    rig.versions.audit();
    steps
}

/// The same steps with every load, and no more than the written accounts
/// account for.
fn check_steps(loads: [Load; 3]) {
    let all = loads.map(|load| {
        let steps = steps_with(load);
        for (what, count) in &steps {
            println!(
                "STEPS held={} written={} what=\"{what}\" steps={count}",
                load.held, load.written
            );
        }
        steps
    });
    let few = &all[0];
    let written = loads[0].written;
    for (what, steps) in few {
        assert!(*steps <= 10 * written, "{what}: {steps} steps");
    }
    assert!(few[0].1 >= written, "the steps are counted");
    for (what, steps) in &few[3..] {
        assert!(*steps <= 32, "{what}: {steps} steps");
    }
    for (load, steps) in loads.iter().zip(&all) {
        assert_eq!(steps, few, "{} accounts", load.held);
    }
}

#[test]
fn a_change_does_not_look_at_unrelated_accounts_or_banks() {
    check_steps([400, 4_000, 40_000].map(Load::quick));
}

/// The sizes of design 31.3: 2,000 accounts written by each bank.
#[test]
#[ignore = "large: run in release"]
fn a_change_does_not_look_at_unrelated_accounts_or_banks_at_full_size() {
    check_steps([8_192, 65_536, 262_144].map(Load::full));
}

/// Versions of a tracked bank named with slots that the root has passed
/// stay, and are not judged again with every root. Another tree may say
/// otherwise, and its word counts.
#[test]
fn versions_under_another_slot_than_the_tracked_one_are_set_aside() {
    let run = |count: u64| {
        let mut rig = Rig::new(1_000);
        rig.create((400, 11), ROOT);
        rig.create((401, 12), (400, 11));
        rig.create((402, 13), (401, 12));
        rig.create((500, 30), (402, 13));
        for n in 0..count {
            rig.write((101 + n, 30), n);
        }
        let aside = |rig: &Rig| rig.versions.store.sizes().2 as u64;
        rig.root((400, 11));
        assert_eq!((rig.versions.len() as u64, aside(&rig)), (count, count));
        let next = rig.steps(|rig| rig.root((401, 12)));
        assert_eq!((rig.versions.len() as u64, aside(&rig)), (count, count));

        // A tree without a root does not track the bank: it is unknown.
        let mut other = BankTree::new();
        rig.versions.purge(&other);
        assert_eq!((rig.versions.len() as u64, aside(&rig)), (count, 0));
        rig.versions.audit();
        // Back to the first one, with only a write to tell.
        rig.write((101, 30), 0);
        rig.root((402, 13));
        assert_eq!((rig.versions.len() as u64, aside(&rig)), (count, count));
        rig.versions.audit();

        // In another tree the root has passed half of the slots.
        let passed = 101 + count / 2;
        other.on_event(&lifecycle(BankEventKind::Rooted, (passed, 20)));
        rig.versions.purge(&other);
        assert_eq!(
            (rig.versions.len() as u64, aside(&rig)),
            (count - count / 2 - 1, 0)
        );
        rig.versions.purge(&rig.tree);
        rig.discard((500, 30));
        assert!(rig.versions.is_empty());
        assert_eq!(rig.versions.store.sizes().1, 0);
        rig.versions.audit();
        next
    };
    let few = run(10);
    assert!(few <= 8, "{few} steps");
    assert_eq!(run(250), few);
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % bound
    }
}

/// Writes of the same accounts again and again, in banks that come and go
/// under changing slots: one membership per version, and no more room than
/// the accounts ever held at once.
#[test]
fn churn_does_not_grow_what_is_held() {
    const KEYS: u64 = 40;
    let mut rig = Rig::new(KEYS as usize);
    let mut rng = Rng(7);
    let mut first = 20;
    for step in 0..6_000 {
        let bank = first + rng.below(6);
        match rng.below(40) {
            0 => {
                // Ids of removed banks are not used again.
                for bank in first..first + 6 {
                    rig.discard((900, bank));
                }
                first += 6;
            }
            1 => rig.read((200 + rng.below(3), bank), rng.below(KEYS)),
            2 => rig.versions.purge(&rig.tree),
            _ => rig.write((200 + rng.below(3), bank), rng.below(KEYS)),
        }
        let (entries, places, _) = rig.versions.store.sizes();
        assert!(entries as u64 <= KEYS, "step {step}: {entries} entries");
        let versions: usize = (0..KEYS)
            .filter_map(|n| rig.versions.store.account(&key(n)))
            .map(|account| account.versions().count())
            .sum();
        assert!(places <= versions, "step {step}: {places} places");
        rig.versions.audit();
    }
    // Every slot used is passed.
    rig.root((300, first + 10));
    assert!(rig.versions.is_empty());
    assert_eq!(rig.versions.store.sizes().1, 0);
    rig.versions.audit();
}

/// All accounts move on from slot to slot of one bank, and each time one
/// stays behind: every place but the last was large once. The room of all
/// lists follows what is in them after every single move.
#[test]
fn places_left_by_almost_all_give_their_room_back() {
    const BANK: u64 = 20;
    for (accounts, audit) in [(64, true), (256, false)] {
        let mut rig = Rig::new(1_000);
        for n in 0..accounts {
            rig.write((200, BANK), n);
        }
        for left in 1..accounts {
            for n in left..accounts {
                rig.write((200 + left, BANK), n);
                let (_, capacity) = rig.versions.store.slack();
                assert!(
                    capacity as u64 <= 4 * accounts,
                    "{capacity} for {accounts} accounts, {left} slots left"
                );
                if audit {
                    rig.versions.audit();
                }
            }
        }
        assert_eq!(rig.versions.store.sizes().1 as u64, accounts);
        rig.versions.audit();
        rig.discard((999, BANK));
        assert!(rig.versions.is_empty());
        rig.versions.audit();
    }
}

/// Accounts refused a version are forgotten by the next purge, but those
/// given a base first are no longer its concern.
#[test]
fn accounts_given_something_are_not_looked_at_as_empty() {
    const STILL_EMPTY: u64 = 4;
    let run = |accounts: u64| {
        let mut rig = Rig::with_limits(VersionLimits {
            max_accounts: 10_000,
            max_versions_per_account: 0,
            ..VersionLimits::default()
        });
        let empty = |rig: &Rig| rig.versions.store.slack().0 as u64;
        for n in 0..accounts {
            if n % 3 == 0 {
                assert_eq!(rig.query((200, 20), n), 0);
            } else {
                rig.write((200, 20), n);
            }
        }
        assert_eq!(
            (rig.versions.len() as u64, empty(&rig)),
            (accounts, accounts)
        );
        rig.versions.audit();
        for n in STILL_EMPTY..accounts {
            if n % 2 == 0 {
                rig.read(ROOT, n);
            } else {
                rig.write(ROOT, n);
            }
        }
        assert_eq!(
            (rig.versions.len() as u64, empty(&rig)),
            (accounts, STILL_EMPTY)
        );
        rig.versions.audit();
        let first = rig.steps(|rig| rig.discard((900, 900)));
        assert_eq!(
            (rig.versions.len() as u64, empty(&rig)),
            (accounts - STILL_EMPTY, 0)
        );
        let second = rig.steps(|rig| rig.discard((901, 901)));
        rig.versions.audit();
        [first, second]
    };
    let few = run(16);
    assert_eq!(few[0], few[1] + STILL_EMPTY);
    assert!(few[0] <= 16, "{few:?} steps");
    assert_eq!(run(6_000), few);
}

/// The first version is in the account itself. This is what that costs every
/// account, with or without one: about 35 MiB for 262,144 of them, instead
/// of one allocation for each account that has a version.
#[test]
fn the_room_of_an_account() {
    let (version, list) = (size_of::<HeldVersion>(), size_of::<Vec<HeldVersion>>());
    let (versions, account) = (size_of::<Versions>(), size_of::<store::Account>());
    println!("held version {version}, versions {versions}, account {account} bytes");
    assert_eq!(versions, version + list);
    assert!(version <= 136 && account <= 384);
}

#[test]
fn versions_of_an_account_match_an_ordered_map() {
    let mut rng = Rng(11);
    let mut versions = Versions::default();
    let mut expected = BTreeMap::new();
    for step in 0..20_000u64 {
        let bank = rng.below(40);
        // Grows and shrinks in turn.
        if (rng.below(10) < 7) == (step / 200 % 2 == 0) {
            if let Some(held) = versions.get_mut(bank) {
                held.position = step as usize;
                expected.insert(bank, step as usize);
            } else if expected.insert(bank, step as usize).is_none() {
                versions.add(HeldVersion {
                    version: Version {
                        bank_id: bank,
                        slot: 1,
                        commit_seq: step,
                        state: AccountState::Closed,
                        damaged: false,
                        exact: None,
                        full: false,
                    },
                    position: step as usize,
                });
            }
        } else {
            let taken = versions.take(bank).map(|version| version.bank_id);
            assert_eq!(taken, expected.remove(&bank).map(|_| bank));
        }
        versions.audit();
        assert!(
            versions
                .iter()
                .map(|held| (held.version.bank_id, held.position))
                .eq(expected.iter().map(|(bank, position)| (*bank, *position))),
            "step {step}"
        );
        assert_eq!(versions.is_empty(), expected.is_empty());
        let bank = rng.below(40);
        assert_eq!(
            versions.get(bank).map(|held| held.position),
            expected.get(&bank).copied()
        );
    }
}

/// The data of a base that a root replaced goes to a later write or read of
/// the same size, and to nothing else.
#[test]
fn data_displaced_by_a_root_is_used_again() {
    fn data(version: Option<&Version>) -> Option<&Vec<u8>> {
        match &version.unwrap().state {
            AccountState::Present { data, .. } => data.as_ref(),
            _ => None,
        }
    }
    let record = |data: &[u8], n: u64| AccountWrite {
        data_len: data.len() as u32,
        ..account(key(n))
    };
    let write = |rig: &mut Rig, bank: BankRef, fixed: AccountWrite, data: &[u8]| {
        rig.seq += 1;
        let mut buf = [0u8; 1024];
        let len = encode_account_write(&mut buf, &prefix(bank, rig.seq), &fixed, data).unwrap();
        let record = AccountWriteRecord::parse(&buf[..len], Framing::Exact).unwrap();
        rig.versions.on_account_write(&rig.tree, &record);
        rig.versions.audit();
    };
    let base = |rig: &Rig, n: u64| {
        let account = rig.versions.store.account(&key(n)).unwrap();
        data(account.base.as_ref()).cloned()
    };
    let held = |rig: &Rig| rig.versions.buffers.sizes().0;

    let mut rig = Rig::new(100);
    write(&mut rig, ROOT, record(&[1; 165], 0), &[1; 165]);
    let account_0 = rig.versions.store.account(&key(0)).unwrap();
    let first = data(account_0.base.as_ref()).unwrap().as_ptr();
    rig.create((101, 11), ROOT);
    write(&mut rig, (101, 11), record(&[2; 165], 0), &[2; 165]);
    assert_eq!(held(&rig), 0);
    rig.root((101, 11));
    rig.versions.audit();
    assert_eq!(held(&rig), 1);
    assert_eq!(base(&rig, 0), Some(vec![2; 165]));

    // Other sizes, no data and incomplete data leave it alone.
    rig.create((102, 12), (101, 11));
    let bank = (102, 12);
    write(&mut rig, bank, record(&[3; 164], 1), &[3; 164]);
    write(&mut rig, bank, record(&[], 2), &[]);
    let closed = AccountWrite {
        lamports: 0,
        acct_flags: ACCT_CLOSED,
        ..account(key(3))
    };
    write(&mut rig, bank, closed, &[]);
    let truncated = AccountWrite {
        data_len: 165,
        acct_flags: ACCT_DATA_TRUNCATED,
        ..account(key(4))
    };
    write(&mut rig, bank, truncated, &[]);
    assert_eq!(held(&rig), 1);

    write(&mut rig, bank, record(&[5; 165], 5), &[5; 165]);
    assert_eq!(held(&rig), 0);
    let used = rig.versions.store.account(&key(5)).unwrap();
    let used = data(used.version(12)).unwrap();
    assert_eq!((used.as_ptr(), used), (first, &vec![5; 165]));
    assert_eq!(base(&rig, 0), Some(vec![2; 165]));

    // Bases without data, or first ones, displace nothing.
    rig.root(bank);
    assert_eq!(held(&rig), 0);
    assert_eq!(base(&rig, 3), None);
    rig.create((103, 13), bank);
    for n in 2..=5 {
        write(&mut rig, (103, 13), record(&[6; 165], n), &[6; 165]);
    }
    rig.root((103, 13));
    rig.versions.audit();
    assert_eq!(held(&rig), 1, "account 5 alone had any");

    // A reply takes it too.
    let fixed = QueryReply {
        prefix: prefix((103, 13), 1),
        query_id: 1_000,
        reply_flags: REPLY_FROZEN,
        ..QueryReply::ZERO
    };
    rig.versions
        .begin_query(1_000, Some((103, 13)), &[key(7)])
        .unwrap();
    let mut buf = [0u8; 1024];
    let mut encoder = QueryReplyEncoder::new(&mut buf, &fixed).unwrap();
    encoder.account(&record(&[7; 165], 7), &[7; 165]).unwrap();
    let len = encoder.finish().unwrap();
    let view = QueryReplyView::parse(&buf[..len], Framing::Exact).unwrap();
    rig.versions.on_query_reply(&rig.tree, &view);
    rig.versions.audit();
    assert_eq!(held(&rig), 0);
    assert_eq!(base(&rig, 7), Some(vec![7; 165]));
    let account_7 = rig.versions.store.account(&key(7)).unwrap();
    assert_eq!(
        data(account_7.base.as_ref()).unwrap().as_ptr(),
        first,
        "through all three"
    );
}

/// Account data of a version, and where it is: the address as a number, as
/// it is compared after the buffer went to another version.
fn data_of(version: Option<&Version>) -> (usize, Vec<u8>) {
    match &version.unwrap().state {
        AccountState::Present {
            data: Some(data), ..
        } => (data.as_ptr() as usize, data.clone()),
        state => panic!("{state:?}"),
    }
}

impl Rig {
    /// A complete write of an account with `len` bytes of `fill`.
    fn write_data(&mut self, bank: BankRef, n: u64, len: usize, fill: u8) {
        self.seq += 1;
        let data = vec![fill; len];
        let fixed = AccountWrite {
            data_len: len as u32,
            ..account(key(n))
        };
        let mut buf = vec![0u8; len + 512];
        let prefix = prefix(bank, self.seq);
        let len = encode_account_write(&mut buf, &prefix, &fixed, &data).unwrap();
        let record = AccountWriteRecord::parse(&buf[..len], Framing::Exact).unwrap();
        self.versions.on_account_write(&self.tree, &record);
    }

    fn base_data(&self, n: u64) -> (usize, Vec<u8>) {
        data_of(self.versions.store.account(&key(n)).unwrap().base.as_ref())
    }

    fn version_data(&self, n: u64, bank: BankRef) -> (usize, Vec<u8>) {
        data_of(
            self.versions
                .store
                .account(&key(n))
                .unwrap()
                .version(bank.1),
        )
    }

    /// `(buffers, bytes)` that are kept for later writes.
    fn kept(&self) -> (usize, usize) {
        self.versions.audit();
        let (count, bytes, _) = self.versions.buffers.sizes();
        (count, bytes)
    }
}

/// Each size occurs once, so that it names the buffer.
#[test]
fn data_of_a_discarded_bank_is_used_again() {
    let mut rig = Rig::new(100);
    rig.write_data(ROOT, 0, 100, 1);
    let base = rig.base_data(0);
    let (gone, next) = ((101, 11), (101, 12));
    rig.create(gone, ROOT);
    rig.write_data(gone, 0, 165, 2);
    rig.write_data(gone, 1, 200, 3);
    let (first, _) = rig.version_data(0, gone);
    let (second, _) = rig.version_data(1, gone);
    assert_eq!(rig.kept(), (0, 0));

    rig.discard(gone);
    assert_eq!(rig.kept(), (2, 365));
    assert_eq!(rig.base_data(0), base);
    assert!(rig.versions.store.find(&key(1)).is_none());

    rig.create(next, ROOT);
    rig.write_data(next, 2, 165, 4);
    assert_eq!(rig.kept(), (1, 200));
    assert_eq!(rig.version_data(2, next), (first, vec![4; 165]));
    rig.write_data(next, 0, 200, 5);
    assert_eq!(rig.kept(), (0, 0));
    assert_eq!(rig.version_data(0, next), (second, vec![5; 200]));
    assert_eq!(rig.version_data(2, next), (first, vec![4; 165]));
    assert_eq!(rig.base_data(0), base);
}

/// A root displaces bases and drops the versions of a losing fork that wrote
/// some of the same accounts. Both are used again, and what survives is
/// neither moved nor changed.
#[test]
fn data_of_a_fork_that_a_root_leaves_behind_is_used_again() {
    let mut rig = Rig::new(100);
    let (winner, loser, child, next) = ((101, 11), (101, 12), (102, 13), (103, 14));
    for (n, len) in [(0, 100), (1, 110), (2, 120)] {
        rig.write_data(ROOT, n, len, 1);
    }
    rig.create(winner, ROOT);
    rig.create(loser, ROOT);
    rig.create(child, winner);
    rig.write_data(winner, 0, 101, 2);
    rig.write_data(winner, 1, 111, 2);
    rig.write_data(loser, 0, 102, 3);
    rig.write_data(loser, 2, 122, 3);
    rig.write_data(loser, 3, 133, 3);
    rig.write_data(child, 0, 103, 4);
    let surviving = [
        rig.version_data(0, winner),
        rig.version_data(1, winner),
        rig.base_data(2),
        rig.version_data(0, child),
    ];
    let freed = [
        (100, rig.base_data(0).0),
        (110, rig.base_data(1).0),
        (102, rig.version_data(0, loser).0),
        (122, rig.version_data(2, loser).0),
        (133, rig.version_data(3, loser).0),
    ];
    assert_eq!(rig.kept(), (0, 0));

    rig.root(winner);
    let now = |rig: &Rig| {
        [
            rig.base_data(0),
            rig.base_data(1),
            rig.base_data(2),
            rig.version_data(0, child),
        ]
    };
    assert_eq!(rig.kept(), (5, 567));
    assert_eq!(now(&rig), surviving);
    assert!(rig.versions.store.find(&key(3)).is_none());

    rig.create(next, child);
    let mut left = (5, 567);
    for (n, (len, address)) in (10..).zip(freed) {
        rig.write_data(next, n, len, 5);
        left = (left.0 - 1, left.1 - len);
        assert_eq!(rig.kept(), left);
        assert_eq!(rig.version_data(n, next), (address, vec![5; len]));
    }
    assert_eq!(now(&rig), surviving);
}

/// One removal, by a discard or by a root, of more than may be kept.
#[test]
fn a_large_removal_keeps_no_more_than_the_bounds() {
    let (winner, loser, next) = ((101, 11), (101, 12), (102, 13));
    for (accounts, len, kept, refused) in [
        (4_500, 8, (4_096, 32_768), 404),
        (80, 64 << 10, (64, 4 << 20), 16),
    ] {
        for by_root in [false, true] {
            let mut rig = Rig::new(10_000);
            rig.create(winner, ROOT);
            rig.create(loser, ROOT);
            for n in 0..accounts {
                rig.write_data(loser, n, len, 1);
            }
            assert_eq!(rig.kept(), (0, 0));
            if by_root {
                rig.root(winner);
            } else {
                rig.discard(loser);
            }
            assert!(rig.versions.is_empty());
            assert_eq!(rig.kept(), kept);
            assert_eq!(rig.versions.buffers.sizes().2, refused);
            rig.create(next, winner);
            rig.write_data(next, 0, len, 2);
            assert_eq!(rig.kept(), (kept.0 - 1, kept.1 - len));
            assert_eq!(rig.version_data(0, next).1, vec![2; len]);
        }
    }
}

#[test]
fn buffers_are_bounded_by_number_and_by_bytes() {
    let filled = |max_accounts: usize, count: usize, len: usize| {
        let mut buffers = Buffers::new(max_accounts);
        for _ in 0..count {
            buffers.keep(vec![1; len]);
        }
        buffers.audit();
        buffers.sizes()
    };
    assert_eq!(filled(5, 8, 10), (5, 50, 3));
    assert_eq!(filled(0, 8, 10), (0, 0, 0));
    assert_eq!(filled(usize::MAX, 5_000, 1), (4_096, 4_096, 904));
    assert_eq!(filled(usize::MAX, 5, 1 << 20), (4, 4 << 20, 1));
    assert_eq!(filled(usize::MAX, 1, 4 << 20), (1, 4 << 20, 0));
    // No room could be made for these, so none is.
    assert_eq!(filled(usize::MAX, 3, (4 << 20) + 1), (0, 0, 0));
    assert_eq!(filled(10, 3, 0), (0, 0, 0));
    let mut buffers = Buffers::new(10);
    let mut loose = Vec::with_capacity(200);
    loose.extend_from_slice(&[1; 165]);
    buffers.keep(loose);
    assert_eq!(buffers.sizes(), (0, 0, 0), "more room than data");
}

/// A full set of sizes that nobody writes any more makes room: one buffer
/// for each that was refused, and no more than one with each write.
#[test]
fn buffers_of_stale_sizes_make_room_one_by_one() {
    let mut buffers = Buffers::new(8);
    for _ in 0..8 {
        buffers.keep(vec![1; 30]);
    }
    assert_eq!(buffers.copy(&[2; 20]), [2; 20]);
    assert_eq!(buffers.sizes(), (8, 240, 0), "none was refused");
    for _ in 0..3 {
        buffers.keep(vec![1; 20]);
    }
    assert_eq!(buffers.sizes(), (8, 240, 3));
    for (held, credits) in [(7, 2), (6, 1), (5, 0), (5, 0)] {
        assert_eq!(buffers.copy(&[2; 20]), [2; 20]);
        assert_eq!(buffers.sizes(), (held, held * 30, credits));
        buffers.audit();
    }
    for _ in 0..3 {
        buffers.keep(vec![1; 20]);
    }
    assert_eq!(buffers.sizes(), (8, 210, 0));

    // However many are refused, only those held can make room.
    for _ in 0..100 {
        buffers.keep(vec![1; 20]);
    }
    assert_eq!(buffers.sizes(), (8, 210, 8));
    assert_eq!(buffers.copy(&[3; 20]), [3; 20]);
    assert_eq!(buffers.sizes(), (7, 190, 7), "used, and none evicted");
    // The larger ones go first.
    for _ in 0..5 {
        buffers.copy(&[4; 10]);
        buffers.audit();
    }
    assert_eq!(buffers.sizes(), (2, 40, 2));
}

/// Sizes and contents in any order: a copy is always the data given and
/// takes exactly its room.
#[test]
fn buffers_of_mixed_sizes_carry_nothing_over() {
    let mut rng = Rng(5);
    let mut buffers = Buffers::new(50);
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut used = 0;
    for step in 0..20_000u64 {
        // Mostly taken, then mostly given back.
        if (rng.below(10) < 7) == (step / 300 % 2 == 0) {
            let data = vec![step as u8; rng.below(7) as usize * 11];
            let (before, _, _) = buffers.sizes();
            let copy = buffers.copy(&data);
            assert_eq!((&copy, copy.capacity()), (&data, data.len()), "step {step}");
            let (after, _, _) = buffers.sizes();
            assert!(before - after <= 1, "step {step}");
            used += before - after;
            out.push(copy);
        } else if !out.is_empty() {
            buffers.keep(out.swap_remove(rng.below(out.len() as u64) as usize));
        }
        buffers.audit();
    }
    assert!(used > 1_000, "{used}");
}

/// Markers move with the slot they were last given.
#[test]
fn damage_markers_have_one_place_each() {
    let mut rig = Rig::new(10);
    for (slot, bank) in [(200, 20), (201, 20), (201, 21), (150, 20)] {
        rig.versions.damage_bank(&rig.tree, bank, slot);
        rig.versions.audit();
    }
    assert_eq!(rig.versions.truncated.len(), 2);
    rig.root((150, 11));
    assert_eq!(
        rig.versions.truncated.keys().copied().collect::<Vec<_>>(),
        [21]
    );
    rig.versions.audit();
}

#[test]
fn marks_match_a_visit_to_every_id() {
    // Powers of two make the longest path.
    let mut ids: Vec<u64> = (0..64).map(|bit| 1 << bit).collect();
    ids.extend([0, 3, 5, 6, 7, 9, (1 << 63) + 1, (1 << 63) - 1]);
    ids.extend([u64::MAX, u64::MAX - 1, u64::MAX - 2]);
    let mut rng = Rng(3);
    let mut marks = Marks::new();
    // `(id, mark when inserted, whether one was set on it since)`.
    let mut held: Vec<(u64, u64, bool)> = Vec::new();
    let mut mark = 0;
    for step in 0..10_000u64 {
        // Grows and shrinks in turn.
        let growing = step / 500 % 2 == 0;
        match rng.below(10) {
            0 | 1 => {
                let at = ids[rng.below(ids.len() as u64) as usize];
                let end = at.saturating_add(rng.below(2));
                mark += 1;
                marks.take_steps();
                marks.mark_below(end, mark);
                assert!(marks.take_steps() <= 65);
                for (id, _, marked) in &mut held {
                    *marked |= *id < end;
                }
            }
            kind if (kind < 8) == growing || held.is_empty() => {
                let id = ids[rng.below(ids.len() as u64) as usize];
                marks.insert(id);
                held.push((id, mark, false));
            }
            _ => {
                let (id, _, _) = held.swap_remove(rng.below(held.len() as u64) as usize);
                marks.remove(id);
            }
        }
        for (id, since, marked) in &held {
            assert_eq!(marks.last_mark(*id) > *since, *marked, "step {step}: {id}");
        }
        if step % 16 == 0 {
            let mut counts = BTreeMap::new();
            for (id, _, _) in &held {
                *counts.entry(*id).or_insert(0) += 1;
            }
            marks.audit(&counts);
        }
    }
}

#[test]
fn a_slab_uses_handles_again_and_keeps_the_others() {
    let mut slab = Slab::new();
    let handles: Vec<usize> = (0..1_000).map(|n| slab.insert(n)).collect();
    for handle in handles.iter().step_by(3) {
        assert_eq!(slab.remove(*handle), Some(*handle));
        assert_eq!(slab.remove(*handle), None);
        assert_eq!(slab.get(*handle), None);
    }
    let removed = 1_000 - slab.len();
    for _ in 0..removed {
        let handle = slab.insert(5_000);
        assert_eq!(handle % 3, 0);
    }
    assert_eq!((slab.len(), slab.entries()), (1_000, 1_000));
    for (handle, value) in slab.iter() {
        let expected = if handle % 3 == 0 { 5_000 } else { handle };
        assert_eq!(*value, expected);
    }
    assert_eq!(slab.get(1_000), None);
}
