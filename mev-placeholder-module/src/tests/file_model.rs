//! A random model of a chain in front of the whole module, with a cache
//! file: forks, closes, accounts made again, records on three pool rings
//! and the events and replies in any order between the rings, cut data,
//! omitted bodies, cut lists of writes, lost records, and a module that
//! ends at any time and starts again on the same file.
//!
//! After every step: an account that is alive at L and that no rooted bank
//! above L wrote is in the file. That is what the next start relies on; it
//! asks for the banks above L only. And with every record delivered, an
//! account that is trusted at a frozen bank, rooted or not, is there what
//! the bank holds. At the end, after a quiet time, the
//! file holds exactly the accounts of the chain, L is at the root and every
//! account is trusted there with its data.
//!
//! A second kind of run ([`run_steady`]) has the root 31 slots behind and
//! short banks that never stop coming. There L has to stay close to the
//! root all the time, not only after the faults.
//!
//! Where the file has no L, or lost it, the provisional slot P is checked in
//! the same way: an account that is alive at P and not in the file is in
//! every archive a fill may come from. Now and then such a fill comes, from
//! an archive of any slot from S up to P.
//!
//! The seeds are fixed. `MEV_FILE_MODEL_SEEDS=n` runs the first n of each
//! kind, `MEV_FILE_MODEL_SEED=s` runs s alone.

use {
    super::*,
    mev_api::{
        account_versions::AccountState,
        wire::{CHANGED_DISCARDED, CHANGED_GONE, REPLY_BANK_NOT_FOUND},
    },
    mev_pool_cache::start::{Fill, Gap},
    std::collections::{BTreeSet, VecDeque},
};

/// Seeds of each kind in a normal run.
const SEEDS: u64 = 1000;
const STEPS: u64 = 1200;
const KEYS: u64 = 5;
/// K, the ring of the replies, is 6.
const RINGS: [u32; 3] = [4, 5, 7];
const LIVE_BANKS: usize = 8;
/// Longer than every backoff.
const LONG_NS: u64 = 11_000_000_000;

type Id = (u64, u64);
type State = BTreeMap<Pubkey, Vec<u8>>;
/// A bank in a `GetChangedAccounts` reply: its flags, and the accounts it
/// stored with their lengths.
type Listed = (Id, u8, Vec<(Pubkey, u64)>);

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 9) % n
    }

    fn index(&mut self, len: usize) -> usize {
        self.below(len as u64) as usize
    }

    fn per_mille(&mut self, p: u64) -> bool {
        self.below(1000) < p
    }
}

/// How often things go wrong, per mille of the records.
#[derive(Clone, Copy, Default)]
struct Faults {
    /// Banks, per mille, that are made on any bank, not on the newest
    /// frozen one, in addition to one in five.
    forks: u64,
    /// `WRITES_TRUNCATED`: the record names no account.
    cut_list: u64,
    /// The record names the account without all of its data, or without
    /// any of it.
    cut_data: u64,
    /// `TX_BODY_OMITTED`: the write is whole.
    no_body: u64,
    lost: u64,
    /// The first module finds no file, and nothing stands in for its fill.
    no_l: bool,
}

#[derive(Clone)]
struct ModelBank {
    id: Id,
    parent: Id,
    frozen: bool,
    seq: u64,
    state: State,
    wrote: BTreeSet<Pubkey>,
}

impl ModelBank {
    fn new(id: Id, parent: Id, frozen: bool, state: State) -> Self {
        Self {
            id,
            parent,
            frozen,
            seq: 0,
            state,
            wrote: BTreeSet::new(),
        }
    }
}

/// What the runs did, so that a run that tests nothing is seen.
#[derive(Clone, Copy, Debug, Default)]
struct Done {
    cut_lists: u64,
    cut_data: u64,
    no_bodies: u64,
    lost: u64,
    closed: u64,
    made: u64,
    restarts: u64,
    complete: u64,
    incomplete: u64,
    /// Fills that counted, and looks at a P that a fill could count for.
    fills: u64,
    provisional: u64,
    /// Accounts found trusted at a frozen bank, over all steps.
    trusted: u64,
}

struct World {
    random: Random,
    now: u64,
    slot: u64,
    bank: u64,
    /// The rooted chain and the banks above it.
    rooted: Vec<ModelBank>,
    live: Vec<ModelBank>,
    gone: BTreeSet<Id>,
    /// Published and not delivered yet, per ring.
    rings: BTreeMap<u32, VecDeque<(u16, Vec<u8>, u64)>>,
    fill: u8,
    faults: Faults,
    done: Done,
}

fn key(n: u64) -> Pubkey {
    [0xC0 + n as u8; 32]
}

impl World {
    fn new(seed: u64, faults: Faults) -> Self {
        Self {
            random: Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            now: T0 + 1000,
            slot: 11,
            bank: 101,
            rooted: vec![ModelBank::new(ROOT, (9, 99), true, State::new())],
            live: vec![ModelBank::new((11, 101), ROOT, false, State::new())],
            gone: BTreeSet::new(),
            rings: BTreeMap::new(),
            fill: 1,
            faults,
            done: Done::default(),
        }
    }

    fn push(&mut self, ring: u32, kind: u16, payload: Vec<u8>) {
        self.rings
            .entry(ring)
            .or_default()
            .push_back((kind, payload, self.now));
    }

    fn root(&self) -> &ModelBank {
        self.rooted.last().unwrap()
    }

    fn event(&mut self, kind: BankEventKind, id: Id, parent: Id) {
        self.now += 1;
        let payload = bank_event(kind, id, parent, self.now);
        self.push(RING_EVENTS, KIND_BANK_EVENT, payload);
    }

    /// The newest frozen bank above the root.
    fn tip(&self) -> Option<usize> {
        (0..self.live.len()).rev().find(|i| self.live[*i].frozen)
    }

    /// A child of a live bank, or of the root; only of a frozen one.
    fn create(&mut self, parent: Option<usize>) {
        let parent = parent.map_or_else(|| self.root(), |i| &self.live[i]);
        if !parent.frozen {
            return;
        }
        let (parent, state) = (parent.id, parent.state.clone());
        self.slot += 1;
        self.bank += 1;
        let id = (self.slot, self.bank);
        self.live.push(ModelBank::new(id, parent, false, state));
        self.event(BankEventKind::Created, id, parent);
    }

    /// One transaction of the live bank `i`: it closes an account, makes
    /// one, writes it, or changes its length.
    fn write(&mut self, i: usize) {
        let key = key(self.random.below(KEYS));
        self.fill = self.fill % 250 + 1;
        let fill = self.fill;
        let cut_list = self.random.per_mille(self.faults.cut_list);
        let cut_data = self.random.per_mille(self.faults.cut_data);
        let no_body = self.random.per_mille(self.faults.no_body);
        let what = self.random.below(10);
        let bank = &mut self.live[i];
        bank.seq += 1;
        let (id, seq) = (bank.id, bank.seq);
        let data = match bank.state.get(&key).map(Vec::len) {
            Some(_) if what < 5 => None,
            Some(_) if what < 7 => Some(vec![fill; 16]),
            Some(len) => Some(vec![fill; len]),
            None => Some(vec![fill; if what < 8 { 8 } else { 16 }]),
        };
        bank.wrote.insert(key);
        match &data {
            None => {
                bank.state.remove(&key);
                self.done.closed += 1;
            }
            Some(data) => {
                if bank.state.insert(key, data.clone()).is_none() {
                    self.done.made += 1;
                }
            }
        }
        let write = match data {
            None => {
                let closed = AccountWrite {
                    acct_flags: ACCT_CLOSED,
                    ..account(key, OWNER, 0, 0)
                };
                (closed, Vec::new())
            }
            Some(data) if cut_data => {
                self.done.cut_data += 1;
                let (acct_flags, copied) = if what.is_multiple_of(2) {
                    (ACCT_DATA_TRUNCATED, data[..4].to_vec())
                } else {
                    (ACCT_DATA_OMITTED, Vec::new())
                };
                let cut = AccountWrite {
                    acct_flags,
                    ..account(key, OWNER, 5, data.len())
                };
                (cut, copied)
            }
            Some(data) => (account(key, OWNER, 5, data.len()), data),
        };
        let payload = if cut_list {
            self.done.cut_lists += 1;
            commit_record(id, seq, None, TX_WRITES_TRUNCATED)
        } else if no_body {
            self.done.no_bodies += 1;
            commit_record(id, seq, Some((&write.0, &write.1)), TX_BODY_OMITTED)
        } else {
            commit_record(id, seq, Some((&write.0, &write.1)), 0)
        };
        let ring = RINGS[self.random.index(RINGS.len())];
        self.push(ring, KIND_TX_COMMIT, payload);
    }

    fn freeze(&mut self, i: usize) {
        let bank = &mut self.live[i];
        if !bank.frozen {
            bank.frozen = true;
            let (id, parent) = (bank.id, bank.parent);
            self.event(BankEventKind::Frozen, id, parent);
        }
    }

    fn freeze_all(&mut self) {
        for i in 0..self.live.len() {
            self.freeze(i);
        }
    }

    /// Roots a frozen child of the root.
    fn advance_root(&mut self) {
        let root = self.root().id;
        let children: Vec<usize> = (0..self.live.len())
            .filter(|i| self.live[*i].parent == root && self.live[*i].frozen)
            .collect();
        if children.is_empty() {
            return;
        }
        let child = children[self.random.index(children.len())];
        self.root_bank(child);
    }

    /// Roots the bank `child` of the root, and drops the banks that do not
    /// descend from it.
    fn root_bank(&mut self, child: usize) {
        let bank = self.live.remove(child);
        let (id, parent) = (bank.id, bank.parent);
        self.rooted.push(bank);
        self.event(BankEventKind::Rooted, id, parent);
        loop {
            let kept: BTreeSet<Id> = self.live.iter().map(|bank| bank.id).chain([id]).collect();
            let Some(i) = self
                .live
                .iter()
                .position(|bank| !kept.contains(&bank.parent))
            else {
                return;
            };
            let bank = self.live.remove(i);
            self.gone.insert(bank.id);
            self.event(BankEventKind::Discarded, bank.id, bank.parent);
        }
    }

    /// Answers what the module asked, from the state as it is now.
    fn answer(&mut self, h: &Harness) {
        for sent in h.fake.take() {
            self.now += 1;
            match sent {
                Sent::Subscribe { version, .. } => {
                    let payload = activation(version, self.now);
                    self.push(RING_STATUS, KIND_SUBSCRIPTION_ACTIVE, payload);
                }
                Sent::GetBanks(id) => self.answer_banks(id),
                Sent::GetAccounts { id, bank, keys } => self.answer_accounts(id, bank, &keys),
                Sent::GetChanged { id, scope, .. } => self.answer_changed(id, scope),
                Sent::Inject { .. } => unreachable!(),
            }
        }
    }

    fn answer_banks(&mut self, query_id: u64) {
        let root = self.root();
        let fixed = BanksReply {
            prefix: prefix(self.now, (0, 0), 0),
            query_id,
            root_slot: root.id.0,
            root_bank_id: root.id.1,
            ..BanksReply::ZERO
        };
        let payload = encoded(|buf| {
            let mut encoder = BanksReplyEncoder::new(buf, &fixed).unwrap();
            for bank in core::iter::once(root).chain(&self.live) {
                let entry = BankEntry {
                    slot: bank.id.0,
                    bank_id: bank.id.1,
                    parent_slot: bank.parent.0,
                    parent_bank_id: bank.parent.1,
                    bank_flags: if bank.frozen { BANK_FROZEN } else { 0 },
                    ..BankEntry::ZERO
                };
                encoder.bank(&entry).unwrap();
            }
            encoder.finish().unwrap()
        });
        self.push(K, KIND_BANKS_REPLY, payload);
    }

    /// The root or a frozen bank above it can be read.
    fn answer_accounts(&mut self, query_id: u64, bank: Id, keys: &[Pubkey]) {
        let found = core::iter::once(self.root())
            .chain(self.live.iter().filter(|bank| bank.frozen))
            .find(|found| found.id == bank);
        let payload = if let Some(found) = found {
            let accounts: Vec<(Pubkey, Option<&[u8]>)> = keys
                .iter()
                .map(|key| (*key, found.state.get(key).map(Vec::as_slice)))
                .collect();
            read_reply(query_id, bank, &accounts, 0)
        } else {
            let fixed = QueryReply {
                prefix: prefix(self.now, bank, 0),
                query_id,
                reply_flags: if bank.0 <= self.root().id.0 {
                    REPLY_BANK_PASSED
                } else {
                    REPLY_BANK_NOT_FOUND
                },
                ..QueryReply::ZERO
            };
            encoded(|buf| {
                QueryReplyEncoder::new(buf, &fixed)
                    .unwrap()
                    .finish()
                    .unwrap()
            })
        };
        self.push(K, KIND_QUERY_REPLY, payload);
    }

    fn answer_changed(&mut self, query_id: u64, scope: ChangedScope) {
        let listed = |bank: &ModelBank, rooted: bool| {
            let alive = |key: &Pubkey| Some((*key, bank.state.get(key)?.len() as u64));
            if bank.frozen {
                let flags = if rooted { CHANGED_ROOTED } else { 0 };
                (
                    bank.id,
                    flags,
                    bank.wrote.iter().filter_map(alive).collect(),
                )
            } else {
                (bank.id, CHANGED_NOT_FROZEN, Vec::new())
            }
        };
        let rooted = self.rooted.iter().map(|bank| (bank, true));
        let mut banks = rooted.chain(self.live.iter().map(|bank| (bank, false)));
        let out: Vec<Listed> = match scope {
            ChangedScope::FromSlot(from) => banks
                .filter(|(bank, _)| bank.id.0 > from)
                .map(|(bank, rooted)| listed(bank, rooted))
                .collect(),
            ChangedScope::Bank { slot, bank_id } => {
                let id = (slot, bank_id);
                let flags = if self.gone.contains(&id) {
                    CHANGED_DISCARDED
                } else {
                    CHANGED_GONE
                };
                vec![
                    banks
                        .find(|(bank, _)| bank.id == id)
                        .map_or((id, flags, Vec::new()), |(bank, rooted)| {
                            listed(bank, rooted)
                        }),
                ]
            }
        };
        let root = self.root().id;
        if out.is_empty() {
            let payload = listed_reply(query_id, None, 0, root, &[]);
            self.push(K, KIND_CHANGED_REPLY, payload);
        }
        let last = out.len().saturating_sub(1);
        for (n, (bank, flags, accounts)) in out.into_iter().enumerate() {
            let more = if n == last { 0 } else { REPLY_MORE };
            let payload = listed_reply(query_id, Some((bank, flags)), more, root, &accounts);
            self.push(K, KIND_CHANGED_REPLY, payload);
        }
    }

    /// One clock for the records and the module, as on one host.
    fn sync(&mut self, h: &Harness) {
        self.now = self.now.max(h.fake.now.load(Ordering::SeqCst)) + 1;
        h.fake.now.store(self.now, Ordering::SeqCst);
    }

    fn advance(&mut self, h: &Harness, ns: u64) {
        h.fake.advance(ns);
        self.sync(h);
    }

    /// Delivers the next record of a ring, or a `LOSS` in its place.
    /// Returns whether there was one.
    fn deliver(&mut self, h: &mut Harness, faults: bool) -> bool {
        self.sync(h);
        let waiting: Vec<u32> = self
            .rings
            .iter()
            .filter(|(_, queue)| !queue.is_empty())
            .map(|(ring, _)| *ring)
            .collect();
        if waiting.is_empty() {
            return false;
        }
        let ring = waiting[self.random.index(waiting.len())];
        let (kind, payload, _) = self.rings.get_mut(&ring).unwrap().pop_front().unwrap();
        if faults && ring != RING_STATUS && self.random.per_mille(self.faults.lost) {
            self.done.lost += 1;
            self.now += 1;
            h.feed(ring, KIND_LOSS, &loss(ring, self.now));
        } else {
            h.feed(ring, kind, &payload);
        }
        true
    }

    /// Delivers everything, the answers included.
    fn drain(&mut self, h: &mut Harness, faults: bool) {
        for _ in 0..4000 {
            self.advance(h, 1_000_000);
            self.answer(h);
            if !self.deliver(h, faults) {
                return;
            }
        }
    }

    fn is_drained(&self) -> bool {
        self.rings.values().all(VecDeque::is_empty)
    }

    fn caught_up(&mut self, h: &mut Harness) {
        self.sync(h);
        h.caught_up(self.now);
        self.now += 1;
    }

    /// Everything delivered, and a long time after it.
    fn rest(&mut self, h: &mut Harness) {
        self.drain(h, false);
        self.caught_up(h);
        self.advance(h, LONG_NS);
        h.tick();
    }

    fn step(&mut self, h: &mut Harness) {
        if self.random.below(6) == 0
            && let Some(ns) = self.rings.values().flatten().map(|record| record.2).min()
        {
            // A sweep that ended while newer records came: T is not after
            // the oldest one that still waits.
            h.caught_up(ns);
        }
        match self.random.below(19) {
            0 | 1 => {
                let fork = self.random.below(5) == 0 || self.random.per_mille(self.faults.forks);
                let parent = if fork && !self.live.is_empty() {
                    Some(self.random.index(self.live.len()))
                } else {
                    self.tip()
                };
                if self.live.len() < LIVE_BANKS {
                    self.create(parent);
                }
            }
            2..=6 => {
                if let Some(i) = (0..self.live.len()).rev().find(|i| !self.live[*i].frozen) {
                    self.write(i);
                }
            }
            7 => {
                let open: Vec<usize> = (0..self.live.len())
                    .filter(|i| !self.live[*i].frozen)
                    .collect();
                if !open.is_empty() {
                    let i = self.random.index(open.len());
                    self.freeze(open[i]);
                }
            }
            8 => {
                if self.live.len() > 2 {
                    self.advance_root();
                }
            }
            9..=17 => {
                self.answer(h);
                for _ in 0..self.random.below(4) {
                    self.deliver(h, true);
                }
            }
            _ => {
                if self.random.below(3) == 0 {
                    self.drain(h, true);
                    if self.is_drained() {
                        self.caught_up(h);
                    }
                }
            }
        }
    }

    /// What the chain does between the end of a module and the next start.
    fn run_unwatched(&mut self) {
        for _ in 0..self.random.below(6) {
            self.create(self.tip());
            let i = self.live.len() - 1;
            if !self.live[i].frozen {
                self.write(i);
            }
            if self.random.below(3) > 0 {
                self.freeze(i);
            }
            if self.live.len() > 2 {
                self.advance_root();
            }
        }
        self.rings.clear();
    }

    /// What the next start relies on.
    fn check_file(&self, h: &Harness) -> Result<(), String> {
        let mirror = h.module.mirror();
        let pools = mirror.pools().unwrap();
        let cache = pools.cache().unwrap();
        let Some(l) = cache.last_complete_slot() else {
            return Ok(());
        };
        let Some(at_l) = self.rooted.iter().find(|bank| bank.id.0 == l) else {
            return Err(format!("L {l} is no root"));
        };
        let above = || self.rooted.iter().filter(|bank| bank.id.0 > l);
        for key in at_l.state.keys() {
            if !cache.contains(key) && !above().any(|bank| bank.wrote.contains(key)) {
                return Err(format!(
                    "{:x} is alive at L {l} (root {}) and not in the file; read_owed {} gap {:?}",
                    key[0],
                    self.root().id.0,
                    mirror.read_owed(),
                    pools.gap(mirror.short_at_root()),
                ));
            }
        }
        Ok(())
    }

    /// P and S, if a fill can count now.
    fn provisional(h: &Harness) -> Option<(u64, u64)> {
        let start = h.module.mirror().pools().unwrap().start();
        start
            .provisional_slot()
            .zip(start.fill_from_slot())
            .filter(|(p, s)| p >= s)
    }

    /// The rooted banks whose state an archive of a slot from S to P can have.
    fn archives(&self, p: u64, s: u64) -> &[ModelBank] {
        let end = self.rooted.partition_point(|bank| bank.id.0 <= p);
        // An archive of a slot without a bank has the bank before it.
        let from = self.rooted.partition_point(|bank| bank.id.0 <= s);
        &self.rooted[from.saturating_sub(1)..end]
    }

    /// What a fill relies on.
    fn check_provisional(&mut self, h: &Harness) -> Result<(), String> {
        let Some((p, s)) = Self::provisional(h) else {
            return Ok(());
        };
        self.done.provisional += 1;
        let cache = h.module.mirror().pools().unwrap().cache().unwrap();
        let archives = self.archives(p, s);
        let at_p = archives.last().unwrap();
        if at_p.id.0 != p {
            return Err(format!("P {p} is no root"));
        }
        for key in at_p.state.keys() {
            let above = || self.rooted.iter().filter(|bank| bank.id.0 > p);
            if cache.contains(key) || above().any(|bank| bank.wrote.contains(key)) {
                continue;
            }
            if let Some(bank) = archives.iter().find(|bank| !bank.state.contains_key(key)) {
                return Err(format!(
                    "{:x} is alive at P {p}, not in the file and not in an archive of {} (S {s})",
                    key[0], bank.id.0,
                ));
            }
        }
        Ok(())
    }

    /// A fill from an archive of some slot from S to P.
    fn fill_file(&mut self, h: &mut Harness) -> Result<(), String> {
        let Some((p, s)) = Self::provisional(h) else {
            return Ok(());
        };
        let slot = s + self.random.below(p - s + 1);
        let at = self.rooted.partition_point(|bank| bank.id.0 <= slot) - 1;
        let entries: Vec<(Pubkey, Pubkey, u64, Vec<u8>)> = self.rooted[at]
            .state
            .iter()
            .map(|(key, data)| {
                let writer = self.rooted[..=at]
                    .iter()
                    .rfind(|bank| bank.wrote.contains(key))
                    .unwrap();
                (*key, OWNER, writer.id.0, data.clone())
            })
            .collect();
        let end = h.module.fill_for_tests(slot, &entries);
        if end != Fill::Done || h.file().0 != Some(p) {
            return Err(format!("a fill of {slot} (S {s}, P {p}): {end:?}"));
        }
        self.done.fills += 1;
        Ok(())
    }

    /// With every record delivered, an account that is trusted at a frozen
    /// bank is there what the bank holds. Returns how many are.
    fn check_trusted(&self, h: &Harness) -> Result<u64, String> {
        let mut trusted = 0;
        if !self.is_drained() {
            return Ok(trusted);
        }
        let mirror = h.module.mirror();
        let frozen = self.live.iter().filter(|bank| bank.frozen);
        for bank in frozen.chain(core::iter::once(self.root())) {
            for key in (0..KEYS).map(key) {
                if !mirror.trusted_at(&[key], bank.id.1) {
                    continue;
                }
                trusted += 1;
                let resolved = mirror.versions().resolve(mirror.tree(), &key, bank.id.1);
                let state = resolved.version.map(|version| &version.state);
                let same = match (state, bank.state.get(&key)) {
                    (Some(AccountState::Present { data, .. }), Some(real)) => {
                        data.as_deref() == Some(&real[..])
                    }
                    (Some(AccountState::Present { .. }) | None, None) => false,
                    (Some(_), None) => true,
                    (_, Some(_)) => false,
                };
                if !same {
                    return Err(format!(
                        "{:x} is trusted at {:?} as {state:?}, the bank holds {:?}",
                        key[0],
                        bank.id,
                        bank.state.get(&key)
                    ));
                }
            }
        }
        Ok(trusted)
    }

    /// Covered banks without a fault, rooted one after the other. Then the
    /// module holds what the chain holds.
    fn check_end(&mut self, h: &mut Harness) -> Result<(), String> {
        for _ in 0..14 {
            self.drain(h, false);
            self.caught_up(h);
            self.freeze_all();
            self.create(self.live.len().checked_sub(1));
            self.advance_root();
            self.advance(h, LONG_NS);
            h.tick();
        }
        self.freeze_all();
        while !self.live.is_empty() {
            self.advance_root();
            self.rest(h);
        }
        self.create(None);
        self.freeze(0);
        self.advance_root();
        for _ in 0..5 {
            self.rest(h);
        }
        self.check_file(h)?;
        self.check_provisional(h)?;
        if h.module
            .mirror()
            .pools()
            .unwrap()
            .start()
            .provisional_slot()
            .is_some()
        {
            self.fill_file(h)?;
            for _ in 0..3 {
                self.create(None);
                self.freeze(0);
                self.advance_root();
                self.rest(h);
            }
            self.check_file(h)?;
        }
        let (l, entries) = h.file();
        let mirror = h.module.mirror();
        let root = self.root().clone();
        match mirror.pools().unwrap().gap(mirror.short_at_root()) {
            Gap::Complete => self.done.complete += 1,
            Gap::Incomplete(why) => return Err(format!("{why:?} after a fill")),
            Gap::Pending => return Err(format!("the gap is open, owed {}", mirror.read_owed())),
        }
        let name = |keys: Vec<&Pubkey>| keys.iter().map(|key| key[0]).collect::<Vec<_>>();
        let (held, alive) = (
            name(entries.keys().collect()),
            name(root.state.keys().collect()),
        );
        if held != alive {
            return Err(format!("the file holds {held:x?}, the chain {alive:x?}"));
        }
        if l != Some(root.id.0) || !h.settled() {
            return Err(format!(
                "L {l:?} root {:?} settled {}",
                root.id,
                h.settled()
            ));
        }
        for (key, data) in &root.state {
            let resolved = mirror.versions().resolve(mirror.tree(), key, root.id.1);
            let same = matches!(
                resolved.version.map(|version| &version.state),
                Some(AccountState::Present { data: Some(held), .. }) if held[..] == data[..]
            );
            if !resolved.trusted || !same {
                let trusted = resolved.trusted;
                return Err(format!("{:x}: trusted {trusted} same {same}", key[0]));
            }
        }
        Ok(())
    }
}

/// The first module: with an L, or without one.
fn first_module(file: &CacheFile, no_l: bool) -> Harness {
    if no_l {
        Harness::new(&cache_config(file, ""))
    } else {
        Harness::first_start(file, "")
    }
}

fn run_one(seed: u64, faults: Faults) -> (Done, Result<(), String>) {
    let file = CacheFile::new();
    let mut h = first_module(&file, faults.no_l);
    let mut world = World::new(seed, faults);
    for step in 0..STEPS {
        let ns = 1_000_000 * (1 + world.random.below(40));
        world.advance(&h, ns);
        if world.random.below(500) == 0 {
            world.done.restarts += 1;
            drop(h);
            world.run_unwatched();
            h = Harness::new(&cache_config(&file, ""));
        } else {
            world.step(&mut h);
        }
        let mut checked = world.check_provisional(&h);
        if world.random.below(60) == 0 {
            checked = checked.and_then(|()| world.fill_file(&mut h));
        }
        if matches!(
            h.module.mirror().pools().unwrap().start().gap(),
            Gap::Incomplete(_)
        ) {
            world.done.incomplete += 1;
        }
        let checked = checked
            .and_then(|()| world.check_file(&h))
            .and_then(|()| world.check_trusted(&h));
        match checked {
            Ok(trusted) => world.done.trusted += trusted,
            Err(error) => return (world.done, Err(format!("step {step}: {error}"))),
        }
    }
    let end = world
        .check_end(&mut h)
        .map_err(|error| format!("end: {error}"));
    (world.done, end)
}

fn run(faults: Faults) -> Done {
    let number = |name: &str| std::env::var(name).ok().and_then(|text| text.parse().ok());
    let seeds = match number("MEV_FILE_MODEL_SEED") {
        Some(seed) => seed..=seed,
        None => 1..=number("MEV_FILE_MODEL_SEEDS").unwrap_or(SEEDS),
    };
    let mut sum = Done::default();
    let mut failed = Vec::new();
    for seed in seeds {
        let (done, end) = run_one(seed, faults);
        sum.cut_lists += done.cut_lists;
        sum.cut_data += done.cut_data;
        sum.no_bodies += done.no_bodies;
        sum.lost += done.lost;
        sum.closed += done.closed;
        sum.made += done.made;
        sum.restarts += done.restarts;
        sum.complete += done.complete;
        sum.incomplete += done.incomplete;
        sum.fills += done.fills;
        sum.provisional += done.provisional;
        sum.trusted += done.trusted;
        if let Err(error) = end {
            failed.push(format!("seed {seed}: {error}"));
        }
    }
    println!("{sum:?}, failed {}", failed.len());
    assert!(failed.is_empty(), "{}\n{}", failed.len(), failed.join("\n"));
    sum
}

#[test]
fn the_file_follows_a_chain_without_faults() {
    run(Faults::default());
}

#[test]
fn the_file_follows_a_chain_with_cut_data_and_omitted_bodies() {
    run(Faults {
        cut_data: 150,
        no_body: 150,
        ..Faults::default()
    });
}

#[test]
fn the_file_follows_a_chain_with_losses() {
    run(Faults {
        lost: 15,
        ..Faults::default()
    });
}

#[test]
fn the_file_follows_a_chain_with_cut_lists_of_writes() {
    run(Faults {
        cut_list: 60,
        ..Faults::default()
    });
}

#[test]
fn the_file_follows_a_chain_with_many_forks_and_cut_data() {
    run(Faults {
        forks: 600,
        cut_data: 300,
        ..Faults::default()
    });
}

#[test]
fn a_file_without_l_is_filled_on_a_chain_without_faults() {
    let done = run(Faults {
        no_l: true,
        ..Faults::default()
    });
    assert!(done.fills >= done.complete && done.provisional > 10 * done.complete);
}

#[test]
fn a_file_without_l_is_filled_on_a_chain_with_losses_and_cut_data() {
    run(Faults {
        no_l: true,
        lost: 15,
        cut_data: 100,
        no_body: 50,
        ..Faults::default()
    });
}

#[test]
fn a_file_without_l_is_filled_on_a_chain_with_cut_lists_and_forks() {
    run(Faults {
        no_l: true,
        cut_list: 60,
        forks: 300,
        ..Faults::default()
    });
}

/// The root is that far behind the newest bank, as on a real chain.
const DEPTH: usize = 31;

impl World {
    /// Roots the oldest bank of the newest bank's chain.
    fn advance_root_to_tip(&mut self) {
        let root = self.root().id;
        let mut at = self.live.len() - 1;
        while self.live[at].parent != root {
            let parent = self.live[at].parent;
            at = self.live.iter().position(|bank| bank.id == parent).unwrap();
        }
        self.root_bank(at);
    }

    /// Delivers what is there. An answer of the validator may stay for the
    /// next slot.
    fn deliver_slot(&mut self, h: &mut Harness, late: bool) {
        let kept = late.then(|| self.rings.remove(&K)).flatten();
        self.sync(h);
        while self.deliver(h, false) {}
        if let Some(kept) = kept {
            self.rings.insert(K, kept);
        }
    }

    /// L, or P without one.
    fn l_behind(&self, h: &Harness) -> u64 {
        let start = h.module.mirror().pools().unwrap().start();
        let at = start.provisional_slot().or(start.last_complete_slot());
        self.root().id.0.saturating_sub(at.unwrap())
    }
}

/// A short bank in every `every`th slot, for a cut list of writes or for a
/// `LOSS`. Returns by how many slots L was behind the root at most, once the
/// first bank with a fault is rooted.
fn short_bank_every(every: u64, by_loss: bool) -> u64 {
    let file = CacheFile::new();
    let mut h = Harness::first_start(&file, "");
    let mut world = World::new(1, Faults::default());
    let mut most = 0;
    for n in 1..=600u64 {
        world.now += 1;
        world.freeze_all();
        world.create(world.live.len().checked_sub(1));
        let short = n.is_multiple_of(every);
        world.faults.cut_list = if short && !by_loss { 1000 } else { 0 };
        world.write(world.live.len() - 1);
        if short && by_loss {
            world.now += 1;
            let payload = loss(RINGS[0], world.now);
            world.push(RINGS[0], KIND_LOSS, payload);
        }
        while world.live.len() > DEPTH {
            world.advance_root();
        }
        for _ in 0..4 {
            world.drain(&mut h, false);
            world.caught_up(&mut h);
            world.advance(&h, 100_000_000);
            h.tick();
        }
        world.check_file(&h).unwrap();
        if n > DEPTH as u64 {
            most = most.max(world.l_behind(&h));
        }
    }
    let reads = h.stats().reads_short.get();
    assert!(reads >= 600 / every, "{reads} reads, one every {every}");
    most
}

/// A table of cases: short banks that come before the root has reached
/// the last one do not stop L.
#[test]
fn l_follows_the_root_with_a_short_bank_now_and_then() {
    for by_loss in [false, true] {
        for every in [40, 33, 30, 20, 8, 2, 1] {
            let most = short_bank_every(every, by_loss);
            println!("every {every} by_loss {by_loss}: at most {most} behind");
            // With a loss in every slot no read ends before the next one.
            let allowed = if by_loss && every == 1 { 5 } else { 2 };
            assert!(most <= allowed, "{most} behind, allowed {allowed}");
        }
    }
}

/// Random chains as deep as a real one, with forks, whose banks are short
/// now and then to the end. Each answer can take until the next slot. L is
/// checked in every slot.
///
/// Every second run has no L, and P is looked at in its place.
fn run_steady(seed: u64) -> Result<u64, String> {
    let file = CacheFile::new();
    let no_l = seed.is_multiple_of(2);
    let mut h = first_module(&file, no_l);
    let mut world = World::new(seed, Faults::default());
    let every = 1 + world.random.below(40);
    let losses = world.random.below(3);
    let answers_late = world.random.below(3) > 0;
    let forks = world.random.below(2) == 1;
    let allowed = match (forks, answers_late) {
        (false, false) => 1,
        // With a short bank in every slot most reads are taken back by the
        // next loss before they end.
        (false, true) if every == 1 => 16,
        (false, true) => 8,
        // A read in a fork counts for nothing once that is dropped. Then L
        // waits for a later read, which can be as far off as the root.
        (true, _) => DEPTH as u64 + 8,
    };
    world.faults.cut_data = world.random.below(2) * 100;
    world.faults.no_body = world.random.below(2) * 100;
    let mut most = 0;
    for n in 1..=250u64 {
        world.freeze_all();
        let tip = world.live.len().checked_sub(1);
        if let Some(tip) = tip.filter(|_| forks)
            && world.random.below(8) == 0
        {
            // A fork beside the bank that the chain goes on with.
            let parent = tip - world.random.below(3.min(tip as u64 + 1)) as usize;
            world.create(Some(parent));
            world.write(world.live.len() - 1);
        }
        world.create(tip);
        let at = world.live.len() - 1;
        for _ in 0..world.random.below(4) {
            world.write(at);
        }
        if world.random.below(every) == 0 {
            if world.random.below(3) < losses {
                // In the place of a record.
                world.write(at);
                let busy: Vec<u32> = RINGS
                    .into_iter()
                    .filter(|ring| world.rings.get(ring).is_some_and(|queue| !queue.is_empty()))
                    .collect();
                let ring = busy[world.random.index(busy.len())];
                world.now += 1;
                let record = (KIND_LOSS, loss(ring, world.now), world.now);
                let queue = world.rings.get_mut(&ring).unwrap();
                let place = world.random.0 as usize % queue.len();
                queue[place] = record;
            } else {
                let cut = core::mem::replace(&mut world.faults.cut_list, 1000);
                world.write(at);
                world.faults.cut_list = cut;
            }
        }
        while world.live.iter().filter(|bank| bank.frozen).count() > DEPTH {
            world.advance_root_to_tip();
        }
        for _ in 0..4 {
            world.answer(&h);
            let late = answers_late && world.random.below(2) == 0;
            world.deliver_slot(&mut h, late);
            world
                .check_file(&h)
                .map_err(|error| format!("slot {n}: {error}"))?;
            world
                .check_provisional(&h)
                .map_err(|error| format!("slot {n}: {error}"))?;
            world
                .check_trusted(&h)
                .map_err(|error| format!("slot {n}: {error}"))?;
            // A sweep that ended while an answer was on its way.
            let waits = world.rings.values().flatten().map(|record| record.2).min();
            match waits {
                Some(ns) => h.caught_up(ns),
                None => world.caught_up(&mut h),
            }
            world.advance(&h, 100_000_000);
            h.tick();
        }
        if n > DEPTH as u64 + 2 {
            let behind = world.l_behind(&h);
            if behind > allowed {
                let mirror = h.module.mirror();
                let start = mirror.pools().unwrap().start();
                return Err(format!(
                    "slot {n}: L is {behind} behind the root {:?}, {}, held {} {:?}",
                    world.root().id,
                    mirror.l_state(),
                    start.held(),
                    start.gap(),
                ));
            }
            most = most.max(behind);
        }
    }
    Ok(most)
}

#[test]
fn l_stays_close_to_the_root_while_short_banks_keep_coming() {
    let number = |name: &str| std::env::var(name).ok().and_then(|text| text.parse().ok());
    let seeds = match number("MEV_FILE_MODEL_SEED") {
        Some(seed) => seed..=seed,
        None => 1..=number("MEV_FILE_MODEL_SEEDS").unwrap_or(SEEDS) / 5,
    };
    let mut behind: BTreeMap<u64, u64> = BTreeMap::new();
    let mut failed = Vec::new();
    for seed in seeds {
        match run_steady(seed) {
            Ok(most) => *behind.entry(most).or_default() += 1,
            Err(error) => failed.push(format!("seed {seed}: {error}")),
        }
    }
    println!(
        "most slots behind, runs: {behind:?}, failed {}",
        failed.len()
    );
    assert!(failed.is_empty(), "{}\n{}", failed.len(), failed.join("\n"));
    // A read that was in vain is rare.
    let far: u64 = behind.range(9..).map(|(_, runs)| runs).sum();
    let runs: u64 = behind.values().sum();
    assert!(far <= runs / 100, "{far} of {runs} more than 8 behind");
}
