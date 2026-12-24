//! A recording as the recorder would have made it of a small chain, and
//! beside it what every account really was in every bank.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    mev_api::wire::{
        ACCT_CLOSED, ACCT_DATA_OMITTED, ACCT_DATA_TRUNCATED, ACCT_MISSING, AccountWrite,
        BANK_FROZEN, BankEntry, BankEvent, BankEventKind, BankStatus, BanksReply,
        BanksReplyEncoder, CaughtUp, DESHRED_ENTRY_FRAMED, DeshredWireTx, FeedPrefix,
        KIND_ACCOUNT_WRITE, KIND_BANK_EVENT, KIND_BANK_STATUS, KIND_BANKS_REPLY, KIND_CAUGHT_UP,
        KIND_DESHRED_WIRE_TX, KIND_LOSS, KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE,
        KIND_TX_COMMIT, LOSS_FLAG_DESHRED, Loss, LossCauseCode, QueryReply, QueryReplyEncoder,
        REPLY_FROZEN, SubscribeHeader, SubscriptionActive, TxBody, TxCommit, TxCommitEncoder,
        encode_account_write, encode_deshred_wire_tx, encode_subscribe,
    },
    mev_feed_file::{
        Block, END_SESSION, ENTRY_END, ENTRY_GAP, ENTRY_MARK, ENTRY_RECORD, End, EntryHead,
        FILE_RECORDING, Gap, Header, Mark, segment_name,
    },
    std::{
        collections::{BTreeMap, BTreeSet, HashMap},
        fs,
        path::Path,
    },
};

pub type Key = [u8; 32];
pub type Bank = (u64, u64);

pub const ID: u64 = 0xFEED;
/// The subscribed owner program, and one that is not.
pub const OWNER: Key = [0xAA; 32];
pub const OTHER: Key = [0xBB; 32];
/// Subscribed by its key.
pub const WATCHED: Key = [0xCC; 32];
pub const PAYER: Key = [0xDD; 32];
pub const PROGRAM: Key = OWNER;

pub const STATUS: u32 = 0;
pub const STORES: u32 = 2;
pub const EVENTS: u32 = 3;
pub const POOL_A: u32 = 4;
pub const POOL_B: u32 = 6;
/// The ring of the replies of a validator with 8 feed rings.
pub const K: u32 = 8;
const NO_RING: u32 = u32::MAX;

pub fn key(n: u8) -> Key {
    let mut key = [n; 32];
    key[0] = 0x11;
    key
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub owner: Key,
    pub lamports: u64,
    pub data: Vec<u8>,
}

/// An account of the subscribed program.
pub fn account(lamports: u64, data: &[u8]) -> Account {
    Account {
        owner: OWNER,
        lamports,
        data: data.to_vec(),
    }
}

pub type Accounts = BTreeMap<Key, Account>;

pub struct Truth {
    pub parent: Bank,
    pub frozen: bool,
    pub accounts: Accounts,
}

/// One record as the validator published it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub ring: u32,
    pub seq: u64,
    pub kind: u16,
    pub payload: Vec<u8>,
}

pub struct Chain {
    pub now: u64,
    pub commit_seq: u64,
    pub banks: HashMap<Bank, Truth>,
    pub root: Bank,
    pub published: Vec<Published>,
    /// How data is copied into the next commits: whole, or so many bytes.
    pub copy: Option<usize>,
    seqs: HashMap<u32, u64>,
    next_bank: u64,
    /// Entries since the last sweep, and those of the file.
    fresh: Vec<(EntryHead, Vec<u8>)>,
    entries: Vec<(EntryHead, Vec<u8>)>,
    pub owners: Vec<Key>,
    pub accounts: Vec<Key>,
    pub flags: u32,
}

impl Chain {
    /// Slot 100 is the root, and 101 is being written to when the
    /// subscription becomes active. Both have `accounts`.
    pub fn new(accounts: &Accounts) -> Self {
        let mut chain = Self {
            now: 1_000_000_000,
            commit_seq: 5_000,
            banks: HashMap::new(),
            root: (100, 1),
            published: Vec::new(),
            copy: None,
            seqs: HashMap::new(),
            next_bank: 3,
            fresh: Vec::new(),
            entries: Vec::new(),
            owners: vec![OWNER],
            accounts: vec![WATCHED],
            flags: 0,
        };
        for (bank, parent, frozen) in [((100, 1), (99, 0), true), ((101, 2), (100, 1), false)] {
            let truth = Truth {
                parent,
                frozen,
                accounts: accounts.clone(),
            };
            chain.banks.insert(bank, truth);
        }
        let mut body = [0u8; SubscriptionActive::SIZE];
        SubscriptionActive {
            prefix: FeedPrefix {
                commit_seq: chain.commit_seq,
                ..FeedPrefix::ZERO
            },
            sub_version: 1,
        }
        .encode(&mut body)
        .unwrap();
        chain.publish(EVENTS, KIND_SUBSCRIPTION_ACTIVE, &body);
        chain
    }

    /// One record on `ring`, as the runner would deliver it.
    pub fn publish(&mut self, ring: u32, kind: u16, body: &[u8]) {
        self.now += 1_000;
        let mut payload = body.to_vec();
        payload[..8].copy_from_slice(&self.now.to_le_bytes());
        payload.resize(payload.len().next_multiple_of(16), 0);
        let seq = self.seqs.entry(ring).or_insert(0);
        let head = EntryHead {
            entry_type: ENTRY_RECORD,
            kind,
            flags: 0,
            ring,
            seq: *seq,
            recv_ns: 0,
        };
        self.published.push(Published {
            ring,
            seq: *seq,
            kind,
            payload: payload.clone(),
        });
        *seq += 1;
        self.fresh.push((head, payload));
    }

    /// The runner takes every ring to its end, one after the other.
    pub fn sweep(&mut self) {
        let time = self.now + 500;
        self.now += 10_000;
        let mut fresh = std::mem::take(&mut self.fresh);
        fresh.sort_by_key(|(head, _)| match head.ring {
            EVENTS => 0,
            ring => ring.saturating_add(1),
        });
        let mut body = [0u8; CaughtUp::SIZE];
        CaughtUp::new(time).encode(&mut body).unwrap();
        let head = EntryHead {
            entry_type: ENTRY_RECORD,
            kind: KIND_CAUGHT_UP,
            ring: NO_RING,
            ..EntryHead::default()
        };
        fresh.push((head, body.to_vec()));
        for (mut head, payload) in fresh {
            self.now += 10;
            head.recv_ns = self.now;
            self.entries.push((head, payload));
        }
    }

    fn event(&mut self, kind: BankEventKind, bank: Bank, parent: Bank) {
        let mut body = [0u8; BankEvent::SIZE];
        BankEvent {
            prefix: FeedPrefix {
                slot: bank.0,
                bank_id: bank.1,
                ..FeedPrefix::ZERO
            },
            event: kind.to_wire(),
            parent_slot: parent.0,
            parent_bank_id: parent.1,
            ..BankEvent::ZERO
        }
        .encode(&mut body)
        .unwrap();
        self.publish(EVENTS, KIND_BANK_EVENT, &body);
    }

    pub fn create(&mut self, slot: u64, parent: Bank) -> Bank {
        let bank = (slot, self.next_bank);
        self.next_bank += 1;
        let accounts = self.banks[&parent].accounts.clone();
        let truth = Truth {
            parent,
            frozen: false,
            accounts,
        };
        self.banks.insert(bank, truth);
        self.event(BankEventKind::Created, bank, parent);
        bank
    }

    pub fn freeze(&mut self, bank: Bank) {
        self.banks.get_mut(&bank).unwrap().frozen = true;
        self.event(BankEventKind::Frozen, bank, (0, 0));
    }

    /// `bank` is the root; what it leaves behind is discarded.
    pub fn set_root(&mut self, bank: Bank) {
        self.root = bank;
        self.event(BankEventKind::Rooted, bank, (0, 0));
        let mut left: Vec<Bank> = self
            .banks
            .keys()
            .copied()
            .filter(|other| !self.line(*other).contains(&bank))
            .collect();
        left.sort_unstable();
        for other in left {
            if !self.line(bank).contains(&other) {
                self.event(BankEventKind::Discarded, other, (0, 0));
            }
            self.banks.remove(&other);
        }
    }

    /// `bank` and its ancestors that are still there.
    pub fn line(&self, bank: Bank) -> BTreeSet<Bank> {
        let mut line = BTreeSet::new();
        let mut at = bank;
        while let Some(truth) = self.banks.get(&at) {
            line.insert(at);
            at = truth.parent;
        }
        line
    }

    pub fn status(&mut self, bank: Bank) {
        let mut body = [0u8; BankStatus::SIZE];
        BankStatus {
            prefix: FeedPrefix {
                slot: bank.0,
                bank_id: bank.1,
                ..FeedPrefix::ZERO
            },
            root_slot: self.root.0,
            block_height: bank.0 * 10,
            ..BankStatus::ZERO
        }
        .encode(&mut body)
        .unwrap();
        self.publish(STATUS, KIND_BANK_STATUS, &body);
    }

    /// The account as a record has it, with the copied data.
    fn shaped<'a>(&self, key: Key, account: &'a Account) -> (AccountWrite, &'a [u8]) {
        let selected = self.owners.contains(&account.owner) || self.accounts.contains(&key);
        let mut copied = &account.data[..];
        let mut flags = 0;
        if account.lamports == 0 {
            copied = &[];
            flags |= ACCT_CLOSED;
            if !selected {
                flags |= ACCT_DATA_OMITTED;
            } else if !account.data.is_empty() {
                flags |= ACCT_DATA_TRUNCATED;
            }
        } else if !selected {
            copied = &[];
            flags |= ACCT_DATA_OMITTED;
        } else if let Some(most) = self.copy
            && most < copied.len()
        {
            copied = &copied[..most];
            flags |= ACCT_DATA_TRUNCATED;
        }
        let write = AccountWrite {
            pubkey: key,
            owner: account.owner,
            lamports: account.lamports,
            data_len: u32::try_from(account.data.len()).unwrap(),
            acct_flags: flags,
            ..AccountWrite::ZERO
        };
        (write, copied)
    }

    /// The state after a store, closed accounts included.
    pub fn store(&mut self, bank: Bank, writes: &[(Key, Account)]) {
        let accounts = &mut self.banks.get_mut(&bank).unwrap().accounts;
        for (key, account) in writes {
            if account.lamports == 0 {
                accounts.remove(key);
            } else {
                accounts.insert(*key, account.clone());
            }
        }
    }

    /// A transaction of the subscribed program. Its payer's store is in
    /// the record too.
    pub fn commit(&mut self, bank: Bank, ring: u32, writes: &[(Key, Account)]) {
        let body = self.commit_body(bank, writes, 0);
        self.publish(ring, KIND_TX_COMMIT, &body);
        self.store(bank, writes);
    }

    /// A record in which the last `left_out` writes are missing.
    pub fn commit_truncated(
        &mut self,
        bank: Bank,
        ring: u32,
        writes: &[(Key, Account)],
        left_out: usize,
    ) {
        let body = self.commit_body(bank, writes, left_out);
        self.publish(ring, KIND_TX_COMMIT, &body);
        self.store(bank, writes);
    }

    /// Stored, and lost on the way: the ring counts it.
    pub fn commit_lost(&mut self, bank: Bank, ring: u32, writes: &[(Key, Account)]) {
        self.commit_seq += 1;
        self.store(bank, writes);
        self.lose(ring, 1);
    }

    fn commit_body(&mut self, bank: Bank, writes: &[(Key, Account)], left_out: usize) -> Vec<u8> {
        let seq = self.commit_seq;
        self.commit_seq += 1;
        let payer = Account {
            owner: [0; 32],
            lamports: seq,
            data: Vec::new(),
        };
        let mut all = vec![(PAYER, payer)];
        all.extend_from_slice(writes);
        let mut signature = [0; 64];
        signature[..8].copy_from_slice(&seq.to_le_bytes());
        let fixed = TxCommit {
            prefix: FeedPrefix {
                slot: bank.0,
                bank_id: bank.1,
                commit_seq: seq,
                ..FeedPrefix::ZERO
            },
            signature,
            fee: 5_000,
            ..TxCommit::ZERO
        };
        let mut out = vec![0u8; 1 << 20];
        let mut encoder = TxCommitEncoder::new(&mut out, &fixed).unwrap();
        let body = TxBody {
            recent_blockhash: [7; 32],
            num_signers: 1,
            num_static_keys: u16::try_from(all.len() + 1).unwrap(),
            num_instructions: 1,
            ..TxBody::ZERO
        };
        encoder
            .body(&body, |out| {
                for (key, _) in &all {
                    out.key(key, true)?;
                }
                out.key(&PROGRAM, false)?;
                out.instruction(u16::try_from(all.len()).unwrap(), [0, 1], &[1, 2, 3])
            })
            .unwrap();
        for (key, account) in &all[..all.len() - left_out] {
            let (write, copied) = self.shaped(*key, account);
            encoder.write(&write, copied).unwrap();
        }
        if left_out > 0 {
            encoder.mark_writes_truncated();
        }
        let len = encoder.finish().unwrap();
        out.truncate(len);
        out
    }

    pub fn standalone(&mut self, bank: Bank, key: Key, account: &Account) {
        let seq = self.commit_seq;
        self.commit_seq += 1;
        self.standalone_at(bank, key, account, seq);
    }

    /// The same with a `commit_seq` taken earlier.
    pub fn standalone_at(&mut self, bank: Bank, key: Key, account: &Account, commit_seq: u64) {
        let prefix = FeedPrefix {
            slot: bank.0,
            bank_id: bank.1,
            commit_seq,
            ..FeedPrefix::ZERO
        };
        let (write, copied) = self.shaped(key, account);
        let mut out = vec![0u8; 1 << 20];
        let len = encode_account_write(&mut out, &prefix, &write, copied).unwrap();
        self.publish(STORES, KIND_ACCOUNT_WRITE, &out[..len]);
        self.store(bank, &[(key, account.clone())]);
    }

    /// What the validator answers to `GetBanks` now.
    pub fn banks_reply(&mut self) {
        let fixed = BanksReply {
            prefix: FeedPrefix {
                commit_seq: self.commit_seq,
                ..FeedPrefix::ZERO
            },
            query_id: 1,
            root_slot: self.root.0,
            root_bank_id: self.root.1,
            ..BanksReply::ZERO
        };
        let mut out = vec![0u8; 1 << 16];
        let mut encoder = BanksReplyEncoder::new(&mut out, &fixed).unwrap();
        for (bank, truth) in &self.banks {
            encoder
                .bank(&BankEntry {
                    slot: bank.0,
                    bank_id: bank.1,
                    parent_slot: truth.parent.0,
                    parent_bank_id: truth.parent.1,
                    bank_flags: if truth.frozen { BANK_FROZEN } else { 0 },
                    ..BankEntry::ZERO
                })
                .unwrap();
        }
        let len = encoder.finish().unwrap();
        self.publish(K, KIND_BANKS_REPLY, &out[..len]);
    }

    /// What the validator answers to `GetAccounts` of the root now.
    pub fn accounts_reply(&mut self, keys: &[Key]) {
        let fixed = QueryReply {
            prefix: FeedPrefix {
                slot: self.root.0,
                bank_id: self.root.1,
                commit_seq: self.commit_seq,
                ..FeedPrefix::ZERO
            },
            query_id: 2,
            reply_flags: REPLY_FROZEN,
            ..QueryReply::ZERO
        };
        let mut out = vec![0u8; 1 << 20];
        let mut encoder = QueryReplyEncoder::new(&mut out, &fixed).unwrap();
        for key in keys {
            let (write, data) = match self.banks[&self.root].accounts.get(key) {
                Some(account) => (
                    AccountWrite {
                        pubkey: *key,
                        owner: account.owner,
                        lamports: account.lamports,
                        data_len: u32::try_from(account.data.len()).unwrap(),
                        ..AccountWrite::ZERO
                    },
                    &account.data[..],
                ),
                None => (
                    AccountWrite {
                        pubkey: *key,
                        acct_flags: ACCT_MISSING,
                        ..AccountWrite::ZERO
                    },
                    &[][..],
                ),
            };
            encoder.account(&write, data).unwrap();
        }
        let len = encoder.finish().unwrap();
        self.publish(K, KIND_QUERY_REPLY, &out[..len]);
    }

    pub fn mark(&mut self, from_slot: u64, keys: u64) {
        self.sweep();
        let head = EntryHead {
            entry_type: ENTRY_MARK,
            recv_ns: self.now,
            ..EntryHead::default()
        };
        let mark = Mark {
            root_slot: self.root.0,
            from_slot,
            keys,
        };
        self.entries.push((head, mark.encode().to_vec()));
    }

    /// A deshredded wire transaction on the dedicated deshred ring.
    pub fn deshred_wire_tx(&mut self, ring: u32, slot: u64, shred: u32, wire: &[u8]) {
        let fixed = DeshredWireTx {
            prefix: FeedPrefix {
                slot,
                ..FeedPrefix::ZERO
            },
            shred_start: shred,
            shred_end_exclusive: shred + 1,
            signature: [0x22; 64],
            wire_len: u32::try_from(wire.len()).unwrap(),
            deshred_flags: DESHRED_ENTRY_FRAMED,
        };
        let mut out = vec![0u8; DeshredWireTx::SIZE + wire.len() + 16];
        let len = encode_deshred_wire_tx(&mut out, &fixed, wire).unwrap();
        self.publish(ring, KIND_DESHRED_WIRE_TX, &out[..len]);
    }

    /// `count` records lost on the dedicated deshred ring, tagged with `LOSS_FLAG_DESHRED`.
    pub fn lose_deshred(&mut self, ring: u32, count: u64) {
        *self.seqs.entry(ring).or_insert(0) += count;
        let mut body = [0u8; Loss::SIZE];
        Loss::synthesised(self.now, ring, LossCauseCode::RingFullOrGap, count)
            .encode(&mut body)
            .unwrap();
        let head = EntryHead {
            entry_type: ENTRY_RECORD,
            kind: KIND_LOSS,
            flags: LOSS_FLAG_DESHRED,
            ring,
            ..EntryHead::default()
        };
        self.fresh.push((head, body.to_vec()));
    }

    /// `count` records of `ring` found no room. The runner says so when it
    /// sees the next one.
    pub fn lose(&mut self, ring: u32, count: u64) {
        *self.seqs.entry(ring).or_insert(0) += count;
        self.runner_loss(ring, LossCauseCode::RingFullOrGap, count);
    }

    /// Lost by the recorder itself: only a gap entry tells.
    pub fn lose_in_recorder(&mut self, ring: u32, count: u64) {
        let seq = self.seqs.entry(ring).or_insert(0);
        let gap = Gap {
            records: count,
            first_seq: *seq,
            last_seq: *seq + count - 1,
            reported: 0,
        };
        *seq += count;
        let head = EntryHead {
            entry_type: ENTRY_GAP,
            ring,
            seq: gap.first_seq,
            ..EntryHead::default()
        };
        self.fresh.push((head, gap.encode().to_vec()));
    }

    pub fn runner_loss(&mut self, ring: u32, cause: LossCauseCode, count: u64) {
        let mut body = [0u8; Loss::SIZE];
        Loss::synthesised(self.now, ring, cause, count)
            .encode(&mut body)
            .unwrap();
        let head = EntryHead {
            entry_type: ENTRY_RECORD,
            kind: KIND_LOSS,
            ring,
            ..EntryHead::default()
        };
        self.fresh.push((head, body.to_vec()));
    }

    pub fn subscription(&self) -> Vec<u8> {
        let mut body = vec![0u8; 4096];
        let header = SubscribeHeader {
            sub_version: 1,
            flags: self.flags,
            max_account_bytes: u32::MAX,
            ..SubscribeHeader::ZERO
        };
        let len = encode_subscribe(&mut body, &header, &self.owners, &self.accounts).unwrap();
        body.truncate(len);
        body
    }

    /// Writes the recording, in two segments and small blocks.
    pub fn write(&mut self, dir: &Path) {
        self.sweep();
        let mut entries = self.entries.clone();
        let records = entries
            .iter()
            .filter(|(head, _)| head.entry_type == ENTRY_RECORD)
            .count();
        let end = End {
            reason: END_SESSION,
            records: records as u64,
            ..End::default()
        };
        let head = EntryHead {
            entry_type: ENTRY_END,
            recv_ns: self.now,
            ..EntryHead::default()
        };
        entries.push((head, end.encode().to_vec()));
        let half = entries.len() / 2;
        let mut index = 0;
        for (segment, part) in (0..).zip([&entries[..half], &entries[half..]]) {
            let mut bytes = Header {
                file_kind: FILE_RECORDING,
                recording_id: ID,
                segment,
                feed_version: 0x1_0000,
                shred_version: 0x1234,
                generation: 9,
                mono_ns: 1_000_000_000,
                real_ns: 2_000_000_000,
                identity: [0x1D; 32],
                subscription: self.subscription(),
            }
            .encode()
            .unwrap();
            for chunk in part.chunks(20) {
                let mut block = Block::new();
                for (head, payload) in chunk {
                    if !block.push(head, payload) {
                        bytes.extend_from_slice(block.seal(index));
                        index += 1;
                        block.clear();
                        assert!(block.push(head, payload));
                    }
                }
                bytes.extend_from_slice(block.seal(index));
                index += 1;
            }
            fs::write(dir.join(segment_name(ID, segment)), bytes).unwrap();
        }
    }
}

pub struct Random(pub u64);

impl Random {
    pub fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }
}

/// The accounts [`story`] plays with.
pub fn keys() -> Vec<Key> {
    (1..=12).map(key).collect()
}

/// A chain with a fork every few slots, with transactions in both, with
/// accounts that come and go, and with a root some slots behind. Keys are
/// read and marked as the recorder does it. `each` is called after every
/// slot with the bank that was just frozen.
pub fn story(seed: u64, slots: u64, mut each: impl FnMut(&mut Chain, Bank)) -> Chain {
    let mut random = Random(seed);
    let first: Accounts = keys()
        .into_iter()
        .take(8)
        .map(|key| (key, account(1_000, &[key[1]; 100])))
        .collect();
    let mut chain = Chain::new(&first);
    chain.banks_reply();
    // Written before its creation could be recorded, so not recorded.
    chain.store((101, 2), &[(key(1), account(5, b"unseen"))]);
    chain.freeze((101, 2));
    let mut tip = (101, 2);
    let mut main = vec![(100, 1), (101, 2)];
    let mut marked = false;
    for slot in (102..102 + 2 * slots).step_by(2) {
        let bank = chain.create(slot, tip);
        let fork = (random.below(3) == 0).then(|| chain.create(slot + 1, tip));
        for _ in 0..3 + random.below(8) {
            let bank = match fork {
                Some(fork) if random.below(3) == 0 => fork,
                _ => bank,
            };
            let key = keys()[usize::try_from(random.below(12)).unwrap()];
            let data = vec![random.below(256) as u8; usize::try_from(random.below(300)).unwrap()];
            let lamports = if random.below(6) == 0 {
                0
            } else {
                1 + random.below(99)
            };
            let written = account(lamports, &data);
            match random.below(5) {
                0 => chain.standalone(bank, key, &written),
                1 | 2 => chain.commit(bank, POOL_A, &[(key, written)]),
                _ => chain.commit(bank, POOL_B, &[(key, written)]),
            }
        }
        chain.status(bank);
        if random.below(2) == 0 {
            chain.sweep();
        }
        chain.freeze(bank);
        if let Some(fork) = fork {
            chain.freeze(fork);
        }
        tip = bank;
        main.push(bank);
        if main.len() > 6 {
            chain.set_root(main[main.len() - 6]);
        }
        chain.sweep();
        if !marked && chain.root.0 >= 101 {
            marked = true;
            chain.accounts_reply(&keys());
            chain.mark(101, 12);
        }
        each(&mut chain, bank);
    }
    chain
}
