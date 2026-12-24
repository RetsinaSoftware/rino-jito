//! The pool cache end to end (design 36, 37): the real placeholder module
//! in the real runner, with a cache file, against the real host
//! (`mev-host`) and a chain of this test that creates, changes and closes
//! accounts of the module's owner program, skips slots, drops forks and
//! roots banks. The runner is ended many times, by signal at any time and
//! by the cache at a chosen point of a write, while the chain goes on.
//! After each restart the module's set at its root must equal what the
//! chain holds at that root, account by account, or the module must say
//! that its set is incomplete.
//!
//! There is no fill tool yet (part D), so "a cold start from the same
//! bank" is the chain's own state at that bank: what a complete read of
//! the validator would give.

use {
    super::{
        EXIT_CLEAN, OWNER, Runner, RunnerArgs, TempDir,
        harness::{SOCKET_NAME, hex, layout_config, limits},
        wait_until,
    },
    mev_api::{
        abi::monotonic_ns,
        wire::{
            ACCT_CLOSED, AccountWrite, BankEventKind, BankStatus, ChangedScope, FeedPrefix,
            KIND_TX_COMMIT, Origin, TxBody, TxCommit, TxCommitEncoder,
        },
    },
    mev_host::{
        AccountsAnswer, AccountsRead, BankList, BankListEntry, ChangedAccount, ChangedAnswer,
        ChangedBank, ChangedRead, ChangedState, Host, HostConfig, Publish, Publisher,
        QueriedAccount, QuerySource, StatusSource,
    },
    std::{
        collections::BTreeMap,
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
        },
        thread,
        time::{Duration, Instant},
    },
};

type Pubkey = [u8; 32];

const PAYER: Pubkey = [0x50; 32];
const SYSTEM: Pubkey = [0; 32];
/// Time between two banks of the chain.
const SLOT: Duration = Duration::from_millis(12);
/// Unrooted banks on the chain before the oldest becomes root.
const DEPTH: usize = 3;
/// Most accounts alive at once; above it the chain closes more than it
/// creates.
const LIVE_TARGET: usize = 48;
/// One record in this many is lost, once the chain has `losses`.
const LOST_ONE_IN: u64 = 60;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Account {
    owner: Pubkey,
    lamports: u64,
    data: Vec<u8>,
}

#[derive(Clone, Debug)]
struct SimBank {
    slot: u64,
    id: u64,
    parent: (u64, u64),
    frozen: bool,
    /// Every account the bank stored; a closed one as the write cache
    /// keeps it: no lamports, no data, owned by the system program.
    stored: BTreeMap<Pubkey, Account>,
}

/// xorshift64*: the chain and the kills are reproducible from one seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

struct Chain {
    /// Rooted banks, oldest first; the last one is the root.
    rooted: Vec<SimBank>,
    /// The banks above the root on the chain that will be rooted.
    live: Vec<SimBank>,
    /// Frozen banks beside the chain: never rooted, removed when the root
    /// passes their slot.
    forks: Vec<SimBank>,
    /// Banks removed without being rooted.
    discarded: Vec<(u64, u64)>,
    /// Every account at the root.
    at_root: BTreeMap<Pubkey, Account>,
    /// The module's owner program's accounts at each rooted slot.
    truth: BTreeMap<u64, BTreeMap<Pubkey, Account>>,
    /// Rooted banks `GetChangedAccounts` can still list.
    window: usize,
    next_id: u64,
    next_key: u64,
    /// Whether the chain writes accounts.
    writes: bool,
    /// Whether records of writes are lost now and then.
    losses: bool,
    /// Accounts that were closed and not made again.
    gone: Vec<Pubkey>,
    recreated: u64,
    /// Those made again by the bank that closed them.
    recreated_at_once: u64,
    lost: u64,
    created: u64,
    changed: u64,
    closed: u64,
    fork_banks: u64,
    skipped_slots: u64,
    changed_from: u64,
    changed_by_id: u64,
    not_available: u64,
}

impl Chain {
    fn new() -> Self {
        let root = SimBank {
            slot: 100,
            id: 1,
            parent: (99, 0),
            frozen: true,
            stored: BTreeMap::new(),
        };
        let mut truth = BTreeMap::new();
        truth.insert(root.slot, BTreeMap::new());
        Self {
            rooted: vec![root],
            live: Vec::new(),
            forks: Vec::new(),
            discarded: Vec::new(),
            at_root: BTreeMap::new(),
            truth,
            window: usize::MAX,
            next_id: 2,
            next_key: 1,
            writes: false,
            losses: false,
            gone: Vec::new(),
            recreated: 0,
            recreated_at_once: 0,
            lost: 0,
            created: 0,
            changed: 0,
            closed: 0,
            fork_banks: 0,
            skipped_slots: 0,
            changed_from: 0,
            changed_by_id: 0,
            not_available: 0,
        }
    }

    fn root(&self) -> (u64, u64) {
        let root = self.rooted.last().unwrap();
        (root.slot, root.id)
    }

    fn tip(&self) -> (u64, u64) {
        self.live
            .last()
            .map_or_else(|| self.root(), |bank| (bank.slot, bank.id))
    }

    /// Every account as of `bank`, if it is the root or above it.
    fn state_at(&self, bank: (u64, u64)) -> Option<(BTreeMap<Pubkey, Account>, bool)> {
        let mut state = self.at_root.clone();
        if bank == self.root() {
            return Some((state, true));
        }
        if let Some(at) = self
            .live
            .iter()
            .position(|live| (live.slot, live.id) == bank)
        {
            for live in &self.live[..=at] {
                state.extend(live.stored.clone());
            }
            return Some((state, self.live[at].frozen));
        }
        let fork = self
            .forks
            .iter()
            .find(|fork| (fork.slot, fork.id) == bank)?;
        for live in &self.live {
            if (live.slot, live.id) == fork.parent || live.slot < fork.parent.0 {
                state.extend(live.stored.clone());
            }
        }
        state.extend(fork.stored.clone());
        Some((state, fork.frozen))
    }

    /// The accounts of the module's owner program that are alive at the
    /// tip, for the chain to change or close.
    fn alive_at_tip(&self) -> Vec<Pubkey> {
        let (state, _) = self.state_at(self.tip()).unwrap();
        state
            .into_iter()
            .filter(|(_, account)| account.owner == OWNER && account.lamports != 0)
            .map(|(key, _)| key)
            .collect()
    }

    fn new_key(&mut self) -> Pubkey {
        let mut key = [0xC0; 32];
        key[..8].copy_from_slice(&self.next_key.to_le_bytes());
        self.next_key += 1;
        key
    }
}

fn key_data(rng: &mut Rng) -> Vec<u8> {
    let len = 8 + rng.below(300) as usize;
    (0..len).map(|_| rng.next() as u8).collect()
}

/// One write of a transaction, as the validator publishes it: nothing
/// without a session or while the owner program is not subscribed. With
/// `lose` the ring counts the record as lost, as when it is full, and the
/// runner reports a `LOSS`. Returns whether that happened.
fn publish_write(
    publisher: &mut Publisher,
    bank: (u64, u64),
    key: Pubkey,
    account: &Account,
    lose: bool,
) -> bool {
    let Some(mut tap) = publisher.tap() else {
        return false;
    };
    if !tap.filter().is_owner_program(&OWNER) {
        return false;
    }
    let commit_seq = tap.reserve_seq(1);
    let max_body = tap.max_body();
    let write = AccountWrite {
        pubkey: key,
        owner: account.owner,
        lamports: account.lamports,
        data_len: account.data.len() as u32,
        acct_flags: if account.lamports == 0 {
            ACCT_CLOSED
        } else {
            0
        },
        ..AccountWrite::ZERO
    };
    let mut signature = [0x5A; 64];
    signature[..8].copy_from_slice(&commit_seq.to_le_bytes());
    let body = TxBody {
        num_signers: 1,
        num_static_keys: 3,
        ..TxBody::ZERO
    };
    // A full ring is a loss the runner reports; the module then asks again.
    let outcome = tap.publish(KIND_TX_COMMIT, max_body, |out, publish_ns| {
        if lose {
            return None;
        }
        let fixed = TxCommit {
            prefix: FeedPrefix {
                publish_ns,
                slot: bank.0,
                bank_id: bank.1,
                commit_seq,
            },
            signature,
            tx_flags: Origin::ReplayOrOther.to_wire(),
            ..TxCommit::ZERO
        };
        let mut encoder = TxCommitEncoder::new(out, &fixed).ok()?;
        encoder
            .body(&body, |body| {
                body.key(&PAYER, true)?;
                body.key(&key, true)?;
                body.key(&OWNER, false)
            })
            .ok()?;
        encoder.write(&write, &account.data).ok()?;
        encoder.finish().ok()
    });
    outcome == Publish::Cancelled
}

fn event(publisher: &mut Publisher, kind: BankEventKind, bank: &SimBank) {
    let _ = publisher.bank_event(kind, bank.slot, bank.id, bank.parent.0, bank.parent.1);
}

/// A bank's writes: accounts created, changed and closed.
fn writes(chain: &Mutex<Chain>, rng: &mut Rng) -> Vec<(Pubkey, Account)> {
    let mut chain = chain.lock().unwrap();
    if !chain.writes {
        return Vec::new();
    }
    let alive = chain.alive_at_tip();
    let mut out: Vec<(Pubkey, Account)> = Vec::new();
    for _ in 0..rng.below(4) {
        let roll = rng.below(10);
        let close_more = alive.len() > LIVE_TARGET;
        if alive.is_empty() || roll < if close_more { 2 } else { 4 } {
            // Now and then an account that was closed before.
            let key = if !chain.gone.is_empty() && rng.below(3) == 0 {
                let at = rng.below(chain.gone.len() as u64) as usize;
                chain.recreated += 1;
                chain.gone.swap_remove(at)
            } else {
                chain.new_key()
            };
            chain.created += 1;
            out.push((
                key,
                Account {
                    owner: OWNER,
                    lamports: 1 + rng.below(1_000_000),
                    data: key_data(rng),
                },
            ));
            continue;
        }
        let key = alive[rng.below(alive.len() as u64) as usize];
        if out.iter().any(|(written, _)| *written == key) {
            continue;
        }
        if roll < if close_more { 7 } else { 6 } {
            chain.closed += 1;
            out.push((
                key,
                Account {
                    owner: SYSTEM,
                    lamports: 0,
                    data: Vec::new(),
                },
            ));
            // Made again at once, in a record on the other ring.
            if rng.below(3) == 0 {
                chain.created += 1;
                chain.recreated += 1;
                chain.recreated_at_once += 1;
                out.push((
                    key,
                    Account {
                        owner: OWNER,
                        lamports: 1 + rng.below(1_000_000),
                        data: key_data(rng),
                    },
                ));
            } else {
                chain.gone.push(key);
            }
        } else {
            chain.changed += 1;
            out.push((
                key,
                Account {
                    owner: OWNER,
                    lamports: 1 + rng.below(1_000_000),
                    data: key_data(rng),
                },
            ));
        }
    }
    out
}

/// One bank from its creation to its freeze. A fork bank is a child of
/// the tip that the chain never builds on; the chain's next bank skips its
/// slot. The writes are published in turn on the pool rings of two
/// publishers, as by two committing threads, beginning with the second:
/// the runner reads ring by ring, so the module can get a later write first.
fn bank(chain: &Mutex<Chain>, publishers: &mut [Publisher; 2], rng: &mut Rng, is_fork: bool) {
    let mut stores = writes(chain, rng);
    if is_fork {
        // Never rooted, so its closes and creations count for nothing
        // later: the keys stay out of the list of closed accounts.
        let mut chain = chain.lock().unwrap();
        for (key, account) in &stores {
            if account.lamports == 0 {
                chain.gone.retain(|gone| gone != key);
            }
        }
    }
    let losses = chain.lock().unwrap().losses;
    let bank = {
        let mut guard = chain.lock().unwrap();
        let parent = guard.tip();
        let highest = guard
            .forks
            .iter()
            .map(|fork| fork.slot)
            .max()
            .unwrap_or(0)
            .max(parent.0);
        let id = guard.next_id;
        guard.next_id += 1;
        let bank = SimBank {
            slot: highest + 1,
            id,
            parent,
            frozen: false,
            stored: BTreeMap::new(),
        };
        if is_fork {
            guard.fork_banks += 1;
            guard.forks.push(bank.clone());
        } else {
            if bank.slot > parent.0 + 1 {
                guard.skipped_slots += 1;
            }
            guard.live.push(bank.clone());
        }
        bank
    };
    event(&mut publishers[0], BankEventKind::Created, &bank);
    let with_bank = |change: &mut dyn FnMut(&mut SimBank)| {
        let mut guard = chain.lock().unwrap();
        let list = if is_fork {
            &mut guard.forks
        } else {
            &mut guard.live
        };
        change(list.iter_mut().find(|b| b.id == bank.id).unwrap());
    };
    for (index, (key, account)) in stores.drain(..).enumerate() {
        with_bank(&mut |stored| {
            stored.stored.insert(key, account.clone());
        });
        let lose = losses && rng.below(LOST_ONE_IN) == 0;
        let publisher = &mut publishers[(index + 1) % 2];
        if publish_write(publisher, (bank.slot, bank.id), key, &account, lose) {
            chain.lock().unwrap().lost += 1;
        }
    }
    // Not frozen for a while: a request in between names it NOT_FROZEN.
    thread::sleep(SLOT / 3);
    with_bank(&mut |stored| stored.frozen = true);
    event(&mut publishers[0], BankEventKind::Frozen, &bank);
}

/// The oldest bank above the root becomes the root once the chain is
/// [`DEPTH`] banks longer; fork banks at or below it are dropped.
fn root(chain: &Mutex<Chain>, publisher: &mut Publisher) {
    let (rooted, dropped) = {
        let mut guard = chain.lock().unwrap();
        if guard.live.len() <= DEPTH {
            return;
        }
        let bank = guard.live.remove(0);
        guard.at_root.extend(bank.stored.clone());
        let owned: BTreeMap<Pubkey, Account> = guard
            .at_root
            .iter()
            .filter(|(_, account)| account.owner == OWNER && account.lamports != 0)
            .map(|(key, account)| (*key, account.clone()))
            .collect();
        guard.truth.insert(bank.slot, owned);
        guard.rooted.push(bank.clone());
        let (dropped, kept): (Vec<SimBank>, Vec<SimBank>) = std::mem::take(&mut guard.forks)
            .into_iter()
            .partition(|fork| fork.slot <= bank.slot);
        guard.forks = kept;
        for fork in &dropped {
            guard.discarded.push((fork.slot, fork.id));
        }
        (bank, dropped)
    };
    event(publisher, BankEventKind::Rooted, &rooted);
    for fork in &dropped {
        event(publisher, BankEventKind::Discarded, fork);
    }
}

fn step(chain: &Mutex<Chain>, publishers: &mut [Publisher; 2], rng: &mut Rng) {
    if rng.below(8) == 0 {
        bank(chain, publishers, rng, true);
    }
    bank(chain, publishers, rng, false);
    root(chain, &mut publishers[0]);
}

struct Source(Arc<Mutex<Chain>>);

struct Read {
    bank: (u64, u64),
    frozen: bool,
    accounts: Vec<Option<Account>>,
}

impl AccountsRead for Read {
    fn bank(&self) -> (u64, u64) {
        self.bank
    }

    fn frozen(&self) -> bool {
        self.frozen
    }

    fn len(&self) -> usize {
        self.accounts.len()
    }

    fn account(&self, index: usize) -> Option<QueriedAccount<'_>> {
        let account = self.accounts.get(index)?.as_ref()?;
        Some(QueriedAccount {
            owner: account.owner,
            lamports: account.lamports,
            executable: false,
            data: &account.data,
        })
    }
}

struct Changes {
    root: (u64, u64),
    banks: Vec<ChangedBank>,
    accounts: Vec<Vec<ChangedAccount>>,
}

impl ChangedRead for Changes {
    fn root(&self) -> (u64, u64) {
        self.root
    }

    fn banks(&self) -> &[ChangedBank] {
        &self.banks
    }

    fn accounts(&self, index: usize, out: &mut Vec<ChangedAccount>) {
        out.clear();
        if let Some(accounts) = self.accounts.get(index) {
            out.extend_from_slice(accounts);
        }
    }
}

/// What a bank stored for `owners`. A closed account is an empty account
/// of the system program in the write cache, so it is not listed.
fn listed(bank: &SimBank, owners: &[Pubkey]) -> Vec<ChangedAccount> {
    bank.stored
        .iter()
        .filter(|(_, account)| owners.contains(&account.owner))
        .map(|(key, account)| ChangedAccount {
            key: *key,
            owner: account.owner,
            lamports: account.lamports,
            data_len: account.data.len() as u64,
        })
        .collect()
}

impl QuerySource for Source {
    fn banks(&self) -> BankList {
        let chain = self.0.lock().unwrap();
        let root = chain.rooted.last().unwrap();
        let banks = std::iter::once(root)
            .chain(&chain.live)
            .chain(&chain.forks)
            .map(|bank| BankListEntry {
                slot: bank.slot,
                bank_id: bank.id,
                parent_slot: bank.parent.0,
                parent_bank_id: bank.parent.1,
                frozen: bank.frozen,
            })
            .collect();
        BankList {
            root_slot: root.slot,
            root_bank_id: root.id,
            banks,
        }
    }

    fn accounts(
        &self,
        bank: Option<(u64, u64)>,
        keys: &[Pubkey],
        _max_data_bytes: usize,
    ) -> AccountsAnswer {
        let chain = self.0.lock().unwrap();
        let bank = bank.unwrap_or_else(|| chain.root());
        let Some((state, frozen)) = chain.state_at(bank) else {
            // A bank the root has passed, or one that never was.
            return if chain
                .rooted
                .iter()
                .any(|rooted| (rooted.slot, rooted.id) == bank)
            {
                AccountsAnswer::BankPassed {
                    slot: bank.0,
                    bank_id: bank.1,
                    read_bytes: 0,
                }
            } else {
                AccountsAnswer::BankNotFound
            };
        };
        AccountsAnswer::Read(Box::new(Read {
            bank,
            frozen,
            accounts: keys
                .iter()
                .map(|key| {
                    state
                        .get(key)
                        .filter(|account| account.lamports != 0)
                        .cloned()
                })
                .collect(),
        }))
    }

    fn changed(&self, scope: ChangedScope, owners: &[Pubkey]) -> ChangedAnswer {
        let mut chain = self.0.lock().unwrap();
        let root = chain.root();
        let mut banks = Vec::new();
        let mut accounts = Vec::new();
        let mut push = |bank: &SimBank, rooted: bool| {
            banks.push(ChangedBank {
                slot: bank.slot,
                bank_id: bank.id,
                rooted,
                state: if bank.frozen {
                    ChangedState::Frozen
                } else {
                    ChangedState::NotFrozen
                },
            });
            accounts.push(if bank.frozen {
                listed(bank, owners)
            } else {
                Vec::new()
            });
        };
        match scope {
            ChangedScope::FromSlot(from) => {
                chain.changed_from += 1;
                let above: Vec<&SimBank> = chain
                    .rooted
                    .iter()
                    .filter(|bank| bank.slot > from)
                    .collect();
                // The rooted part is complete only while the slot asked
                // from is among the rooted banks still held.
                if above.len() > chain.window {
                    drop(above);
                    chain.not_available += 1;
                    return ChangedAnswer::NotAvailable { root };
                }
                for bank in above {
                    push(bank, true);
                }
                for bank in chain.live.iter().chain(&chain.forks) {
                    push(bank, false);
                }
            }
            ChangedScope::Bank { slot, bank_id } => {
                chain.changed_by_id += 1;
                let held = chain.rooted.len().saturating_sub(chain.window);
                let rooted = chain.rooted[held..]
                    .iter()
                    .find(|bank| (bank.slot, bank.id) == (slot, bank_id));
                let other = chain
                    .live
                    .iter()
                    .chain(&chain.forks)
                    .find(|bank| (bank.slot, bank.id) == (slot, bank_id));
                if let Some(bank) = rooted {
                    push(bank, true);
                } else if let Some(bank) = other {
                    push(bank, false);
                } else {
                    banks.push(ChangedBank {
                        slot,
                        bank_id,
                        rooted: false,
                        state: if chain.discarded.contains(&(slot, bank_id)) {
                            ChangedState::Discarded
                        } else {
                            ChangedState::Gone
                        },
                    });
                    accounts.push(Vec::new());
                }
            }
        }
        ChangedAnswer::Read(Box::new(Changes {
            root,
            banks,
            accounts,
        }))
    }
}

struct Ticks(Arc<Mutex<Chain>>);

impl StatusSource for Ticks {
    fn bank_status(&self) -> Option<BankStatus> {
        let chain = self.0.lock().unwrap();
        let tip = chain.live.last().or(chain.rooted.last()).unwrap();
        Some(BankStatus {
            prefix: FeedPrefix {
                slot: tip.slot,
                bank_id: tip.id,
                ..FeedPrefix::ZERO
            },
            parent_slot: tip.parent.0,
            root_slot: chain.root().0,
            tick_height: monotonic_ns() / 5_000_000,
            max_tick_height: u64::MAX,
            ..BankStatus::ZERO
        })
    }
}

/// The module's dump of its set (`pool_dump`).
#[derive(Debug, Default)]
struct Dump {
    root_slot: Option<u64>,
    settled: bool,
    l: Option<u64>,
    gap: String,
    held: u64,
    /// Writes that came after a later one of the same account and bank.
    /// This chain writes an account twice in one bank only when it makes it
    /// again after closing it: the module got the creation first.
    reordered: u64,
    /// `account` lines by key: the rest of the line.
    accounts: BTreeMap<String, String>,
    /// Keys of the `entry` lines: what the file holds.
    entries: Vec<String>,
}

fn read_dump(path: &Path) -> Option<Dump> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut dump = Dump::default();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        match words.next()? {
            "root" => dump.root_slot = words.next()?.parse().ok(),
            "settled" => dump.settled = words.next()? == "1",
            "l" => dump.l = words.next()?.parse().ok(),
            "gap" => dump.gap = words.collect::<Vec<_>>().join(" "),
            "held" => dump.held = words.next()?.parse().ok()?,
            "reordered" => dump.reordered = words.next()?.parse().ok()?,
            "account" => {
                let key = words.next()?.to_owned();
                dump.accounts
                    .insert(key, words.collect::<Vec<_>>().join(" "));
            }
            "entry" => dump.entries.push(words.next()?.to_owned()),
            _ => {}
        }
    }
    Some(dump)
}

/// What the dump shows for `account` when the module has it whole and
/// trusted.
fn account_line(account: &Account) -> String {
    let data: String = account
        .data
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(
        "owner={} lamports={} len={} data={data} trusted=1",
        hex(&account.owner),
        account.lamports,
        account.data.len(),
    )
}

enum Outcome {
    /// The gap closed, and the set at this root equals the chain's.
    Equal { accounts: usize },
    /// The module said that its set is incomplete.
    Incomplete(String),
}

/// Waits for the module to close its gap with nothing held, or to report
/// an incomplete set. With a closed gap the dump must equal the chain at
/// the dump's root. `None` if the runner ended first, which only one that
/// ends itself at a write point (`may_end`) is allowed to. `first`: the
/// file is new, so the set is incomplete for want of a start until the
/// module has settled and taken its stand-in for the fill.
fn outcome(
    runner: &mut Runner,
    chain: &Mutex<Chain>,
    dump_path: &Path,
    round: usize,
    may_end: bool,
    first: bool,
) -> Option<Outcome> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last = None;
    loop {
        if runner.try_exit().is_some() {
            assert!(
                may_end,
                "round {round}: the runner ended; lines: {:#?}",
                runner.lines()
            );
            return None;
        }
        if let Some(dump) = read_dump(dump_path) {
            let no_start_yet = first && dump.gap == "Incomplete(NoStart)";
            if dump.gap.starts_with("Incomplete") && !no_start_yet {
                return Some(Outcome::Incomplete(dump.gap));
            }
            if dump.settled && dump.gap == "Complete" && dump.held == 0 && dump.l.is_some() {
                let root_slot = dump.root_slot.expect("a settled module has a root");
                let truth = chain.lock().unwrap().truth.get(&root_slot).cloned();
                let truth = truth.unwrap_or_else(|| {
                    panic!("round {round}: the module's root {root_slot} is no root of the chain")
                });
                let expected: BTreeMap<String, String> = truth
                    .iter()
                    .map(|(key, account)| (hex(key), account_line(account)))
                    .collect();
                if dump.accounts == expected {
                    // Every account of the set is in the file as well.
                    for key in expected.keys() {
                        assert!(
                            dump.entries.contains(key),
                            "round {round}: {key} is in the set at root {root_slot} and not in \
                             the file"
                        );
                    }
                    assert!(dump.l <= Some(root_slot), "round {round}: {dump:?}");
                    return Some(Outcome::Equal {
                        accounts: expected.len(),
                    });
                }
                // A read by key may still be on its way for this root; the
                // dump after it must match.
                last = Some((dump, expected));
            }
        }
        if Instant::now() > deadline {
            match last {
                Some((dump, expected)) => panic!(
                    "round {round}: the set differs from the chain at root {:?}\nmodule: \
                     {:#?}\nchain: {expected:#?}\nlines: {:#?}",
                    dump.root_slot,
                    dump.accounts,
                    runner.lines()
                ),
                None => panic!(
                    "round {round}: no closed gap and no report within 30 s; dump: {:?}\nlines: \
                     {:#?}",
                    read_dump(dump_path),
                    runner.lines()
                ),
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// The shred version the validator of these tests states. The cache file
/// is of that ledger; without one it would keep no last complete slot.
const SHRED_VERSION: u16 = 4242;

struct Fixture {
    _dir: TempDir,
    dir: PathBuf,
    socket: PathBuf,
    host: Arc<Host>,
    chain: Arc<Mutex<Chain>>,
    stop: Arc<AtomicBool>,
    steps: Arc<AtomicU64>,
    driver: Option<thread::JoinHandle<()>>,
}

impl Fixture {
    fn new(tag: &str, seed: u64) -> Self {
        Self::stating(tag, seed, SHRED_VERSION)
    }

    /// `shred_version`: what the validator states in its Welcome; 0 for
    /// none, as one before control protocol 1.3.
    fn stating(tag: &str, seed: u64, shred_version: u16) -> Self {
        let dir = TempDir::new(tag);
        let mut config = HostConfig::new(dir.path().join(SOCKET_NAME));
        config.shred_version = shred_version;
        config.layout = layout_config();
        config.limits = limits();
        // Runners come and go quickly here: no wait between two attaches.
        config.timing.attach_interval_ns = 1_000_000;
        config.timing.short_session_ns = 0;
        let socket = config.socket_path.clone();
        let host = Host::new(config).unwrap();
        let chain = Arc::new(Mutex::new(Chain::new()));
        host.set_query_source(Some(
            Arc::new(Source(Arc::clone(&chain))) as Arc<dyn QuerySource>
        ));
        host.set_status_source(Some(Arc::new(Ticks(Arc::clone(&chain)))));
        host.start_service().unwrap();
        host.start_query().unwrap();
        host.start_accepting().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let steps = Arc::new(AtomicU64::new(0));
        let driver = {
            let (host, chain, stop, steps) = (
                Arc::clone(&host),
                Arc::clone(&chain),
                Arc::clone(&stop),
                Arc::clone(&steps),
            );
            thread::spawn(move || {
                let mut publishers = [host.publisher(), host.publisher()];
                let mut rng = Rng(seed | 1);
                while !stop.load(SeqCst) {
                    step(&chain, &mut publishers, &mut rng);
                    steps.fetch_add(1, SeqCst);
                    thread::sleep(SLOT * 2 / 3);
                }
            })
        };
        Self {
            dir: dir.path().to_path_buf(),
            _dir: dir,
            socket,
            host,
            chain,
            stop,
            steps,
            driver: Some(driver),
        }
    }

    fn sets(&self, dump: &Path, more: &[&str]) -> Vec<String> {
        let mut sets = vec![
            format!("owners={}", hex(&OWNER)),
            "stats_secs=1".to_string(),
            format!("cache={}", self.dir.join("pools.cache").display()),
            "cache_entries=1024".to_string(),
            "cache_bytes=1048576".to_string(),
            "cache_label=e2e".to_string(),
            format!("pool_dump={}", dump.display()),
        ];
        sets.extend(more.iter().map(|set| set.to_string()));
        sets
    }

    fn spawn(&self, dump: &Path, more: &[&str]) -> Runner {
        wait_until(None, "the host to be free for a runner", || {
            !self.host.status().attached
        });
        let _ = std::fs::remove_file(dump);
        Runner::spawn(
            &self.socket,
            &RunnerArgs::placeholder("park:100", &self.sets(dump, more)),
        )
    }

    /// Lets the chain make `banks` more banks.
    fn run_chain(&self, banks: u64) {
        let until = self.steps.load(SeqCst) + banks;
        wait_until(None, "the chain to go on", || {
            self.steps.load(SeqCst) >= until
        });
    }

    fn end(mut self) {
        self.stop.store(true, SeqCst);
        self.driver.take().unwrap().join().unwrap();
        wait_until(None, "the host to see the end", || {
            !self.host.status().attached
        });
        self.host.shutdown();
    }
}

fn seed() -> u64 {
    std::env::var("MEV_CACHE_E2E_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(|| monotonic_ns() ^ u64::from(std::process::id()))
}

fn rounds() -> usize {
    std::env::var("MEV_CACHE_E2E_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(40)
}

/// The first start of a file: no last complete slot, so the gap is
/// incomplete until a fill. The test stands in for the fill tool: the
/// chain has not written yet, so "no account of the owner program exists"
/// is true, and `cache_assume_empty` lets the module take that as its fill.
fn first_start(fixture: &Fixture) -> Runner {
    let dump = fixture.dir.join("dump-first");
    let mut runner = fixture.spawn(&dump, &["cache_assume_empty=1"]);
    match outcome(&mut runner, &fixture.chain, &dump, 0, false, true) {
        Some(Outcome::Equal { accounts }) => assert_eq!(accounts, 0),
        Some(Outcome::Incomplete(why)) => panic!("the first start stayed incomplete: {why}"),
        None => unreachable!(),
    }
    fixture.chain.lock().unwrap().writes = true;
    runner
}

/// The runner is ended at random times and at random points of a cache
/// write, again and again, while the chain creates, changes and closes
/// accounts. Every restart closes its gap with the set of the chain, or
/// says that the set is incomplete.
#[test]
fn a_runner_ended_at_any_point_has_its_set_back_or_says_it_is_incomplete() {
    let seed = seed();
    let rounds = rounds();
    eprintln!("cache e2e: seed {seed}, {rounds} rounds");
    let fixture = Fixture::new("cachekill", seed);
    let mut rng = Rng(seed.rotate_left(17) | 1);
    let mut runner = first_start(&fixture);
    fixture.chain.lock().unwrap().losses = true;
    let (mut equal, mut incomplete) = (0usize, 0usize);
    let (mut by_signal, mut by_point) = (0usize, 0usize);
    let mut largest = 0usize;
    // By the last dump of every runner that was ended: at least so many.
    let mut made_before_closed = 0u64;
    let mut last_dump = fixture.dir.join("dump-first");
    for round in 1..=rounds {
        // End the running one: by SIGKILL after a random time, or it ends
        // itself at a point of a cache write (`cache_kill_after`), in which
        // case it is already going down or goes down within the wait.
        thread::sleep(Duration::from_millis(rng.below(150)));
        if runner.try_exit().is_none() {
            runner.signal(libc::SIGKILL);
            by_signal += 1;
        } else {
            by_point += 1;
        }
        runner.wait_status();
        drop(runner);
        made_before_closed += read_dump(&last_dump).map_or(0, |dump| dump.reordered);
        // The gap: the chain goes on without a module.
        fixture.run_chain(rng.below(12));
        let dump = fixture.dir.join(format!("dump-{round}"));
        let kill_after = [format!("cache_kill_after={}", 1 + rng.below(120))];
        let with_kill = [kill_after[0].as_str()];
        let more: &[&str] = if round % 2 == 0 { &with_kill } else { &[] };
        runner = fixture.spawn(&dump, more);
        last_dump.clone_from(&dump);
        match outcome(
            &mut runner,
            &fixture.chain,
            &dump,
            round,
            round % 2 == 0,
            false,
        ) {
            Some(Outcome::Equal { accounts }) => {
                equal += 1;
                largest = largest.max(accounts);
            }
            Some(Outcome::Incomplete(why)) => {
                incomplete += 1;
                assert!(
                    runner
                        .lines()
                        .iter()
                        .any(|line| line.contains("pool set incomplete")),
                    "round {round}: incomplete ({why}) without the report"
                );
                eprintln!("cache e2e: round {round} incomplete: {why}");
                break;
            }
            None => {}
        }
    }
    let chain = fixture.chain.lock().unwrap();
    eprintln!(
        "cache e2e: seed {seed} rounds {rounds} equal {equal} incomplete {incomplete} \
         killed_by_signal {by_signal} ended_at_a_write_point {by_point} largest_set {largest} \
         chain: created {} recreated {} ({} by the same bank, the module got {made_before_closed} \
         of them before the close) lost {} changed {} closed {} fork_banks {} skipped_slots {} \
         rooted {} changed_from {} changed_by_id {} not_available {}",
        chain.created,
        chain.recreated,
        chain.recreated_at_once,
        chain.lost,
        chain.changed,
        chain.closed,
        chain.fork_banks,
        chain.skipped_slots,
        chain.rooted.len(),
        chain.changed_from,
        chain.changed_by_id,
        chain.not_available,
    );
    // The chain did what the gap is about, and most restarts closed it.
    assert!(chain.created > 20 && chain.changed > 5 && chain.closed > 5);
    assert!(chain.recreated > 0 && chain.recreated_at_once > 0 && chain.lost > 0);
    assert!(made_before_closed > 0, "the module got every close first");
    assert!(chain.fork_banks > 0 && chain.skipped_slots > 0);
    assert!(equal >= rounds / 4, "equal {equal} of {rounds}");
    assert!(by_signal > 0 && largest > 0);
    drop(chain);
    // The last one may have ended itself at a write point.
    if runner.try_exit().is_none() {
        runner.signal(libc::SIGTERM);
        assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    }
    fixture.end();
}

/// A gap that the validator can no longer list: the module says that its
/// set is incomplete and runs on.
#[test]
fn a_gap_beyond_the_window_is_reported_and_the_module_runs_on() {
    let fixture = Fixture::new("cachewindow", 7);
    let mut runner = first_start(&fixture);
    fixture.run_chain(20);
    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    drop(runner);
    // Two rooted banks are all the validator still lists; the gap is
    // longer.
    fixture.chain.lock().unwrap().window = 2;
    fixture.run_chain(12);
    let dump = fixture.dir.join("dump-window");
    let mut runner = fixture.spawn(&dump, &[]);
    match outcome(&mut runner, &fixture.chain, &dump, 1, false, false) {
        Some(Outcome::Incomplete(why)) => assert_eq!(why, "Incomplete(NotAvailable)"),
        _ => panic!("a gap beyond the window was closed"),
    }
    runner.wait_for_line("the report", |line| line.contains("pool set incomplete"));
    assert!(fixture.chain.lock().unwrap().not_available >= 1);
    // It runs on: records are still delivered and reported.
    let before = fixture.steps.load(SeqCst);
    fixture.run_chain(10);
    assert!(fixture.steps.load(SeqCst) > before);
    assert!(runner.try_exit().is_none());
    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    fixture.end();
}

/// A validator that states no shred version (one before control protocol
/// 1.3): the file keeps no last complete slot, so the pool set stays
/// incomplete, here even with the stand-in for the fill, and the module
/// runs on and stores what it finds.
#[test]
fn a_validator_that_states_no_shred_version_leaves_the_set_incomplete() {
    let fixture = Fixture::stating("cachenoshred", 11, 0);
    let dump = fixture.dir.join("dump");
    let mut runner = fixture.spawn(&dump, &["cache_assume_empty=1"]);
    runner.wait_for_line("the state of the file", |line| {
        line.contains("placeholder: cache created ")
            && line.contains(" shred_version=0 dropped_l=- ")
    });
    runner.wait_for_line("the report", |line| {
        line.contains("pool set incomplete (NoStart)")
    });
    fixture.chain.lock().unwrap().writes = true;
    fixture.run_chain(20);
    wait_until(None, "accounts in the file", || {
        read_dump(&dump).is_some_and(|dump| dump.settled && !dump.entries.is_empty())
    });
    let dump = read_dump(&dump).unwrap();
    assert_eq!(dump.gap, "Incomplete(NoStart)");
    assert_eq!(dump.l, None);
    assert!(
        !runner
            .lines()
            .iter()
            .any(|line| line.contains("pool set taken as whole") || line.contains("gap closed"))
    );
    assert!(runner.try_exit().is_none());
    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    fixture.end();
}

/// Not a test by default: a start with a large cache file. The file is
/// made here with `MEV_CACHE_E2E_LARGE` entries (1,000,000 if not set) of
/// 64 bytes, then a runner starts with it. The module opens and scans the
/// file in its own thread and subscribes when that is done, so
/// `mev_create` returns at once and no callback pays for the file: the
/// runner is attached within the validator's second for a ready runner,
/// and stays attached past the watchdog's two seconds while the chain
/// runs. Prints the times and the runner's longest callback.
///
/// ```text
/// cargo test --release -p mev-runner --test e2e -- --ignored --exact \
///   cache::measure_a_start_with_a_large_file --nocapture
/// ```
#[test]
#[ignore = "measurement: makes a file of about 200 MB under the temp dir"]
fn measure_a_start_with_a_large_file() {
    use mev_pool_cache::file::{Ledger, Options, open};
    let entries: u64 = std::env::var("MEV_CACHE_E2E_LARGE")
        .ok()
        .and_then(|entries| entries.parse().ok())
        .unwrap_or(1_000_000);
    let bytes = entries * 64;
    let fixture = Fixture::new("cachelarge", 5);
    let path = fixture.dir.join("pools.cache");
    let made = Instant::now();
    {
        let options = Options {
            label: "e2e".to_owned(),
            ledger: Ledger::ShredVersion(u32::from(SHRED_VERSION)),
            ..Options::new(&path, entries, bytes)
        };
        let mut cache = open(&options).cache.expect("a new cache file");
        for n in 0..entries {
            let mut key = [0xA5u8; 32];
            key[..8].copy_from_slice(&n.to_le_bytes());
            cache.put(&key, &OWNER, 1, &[n as u8; 64]).unwrap();
        }
        assert!(cache.set_last_complete_slot(1));
    }
    let made = made.elapsed();
    let file_bytes = std::fs::metadata(&path).unwrap().len();
    // The fixture's arguments with the sizes of this file, and without the
    // dump of the set, which is a test aid that writes every entry.
    let sets: Vec<String> = fixture
        .sets(&fixture.dir.join("unused"), &[])
        .into_iter()
        .filter(|set| !set.starts_with("pool_dump="))
        .map(|set| {
            if set.starts_with("cache_entries=") {
                format!("cache_entries={entries}")
            } else if set.starts_with("cache_bytes=") {
                format!("cache_bytes={bytes}")
            } else {
                set
            }
        })
        .collect();
    fixture.chain.lock().unwrap().writes = true;
    let spawned = Instant::now();
    let mut runner = Runner::spawn(&fixture.socket, &RunnerArgs::placeholder("park:100", &sets));
    runner.wait_for_line("the attach", |line| line.contains("attached generation"));
    let attached = spawned.elapsed();
    assert!(fixture.host.status().attached);
    let opened = runner.wait_for_line("the open of the file", |line| {
        line.contains(&format!("placeholder: cache kept entries={entries} "))
    });
    let opened_after = spawned.elapsed();
    // More entries than the placeholder watches: its set is incomplete,
    // and it says so once it has subscribed.
    runner.wait_for_line("the state of the set", |line| line.contains("pool set"));
    // Past the ready deadline (1 s) and the watchdog (2 s), with records
    // coming in.
    let before = fixture.steps.load(SeqCst);
    while spawned.elapsed() < opened_after + Duration::from_secs(4) {
        assert!(runner.try_exit().is_none(), "the runner ended");
        assert!(fixture.host.status().attached, "the session was detached");
        thread::sleep(Duration::from_millis(50));
    }
    assert!(fixture.steps.load(SeqCst) > before + 20);
    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    let stats = runner
        .lines()
        .into_iter()
        .rev()
        .find(|line| line.starts_with("mev-runner stats:"))
        .expect("the runner's stats");
    let at = stats.find(" sweeps=").unwrap();
    println!(
        "LARGE entries={entries} file_bytes={file_bytes} made_in_ms={} attached_after_ms={} \
         open_logged_after_ms={} open: {} runner:{}",
        made.as_millis(),
        attached.as_millis(),
        opened_after.as_millis(),
        opened.rsplit(' ').next().unwrap_or_default(),
        &stats[at..],
    );
    fixture.end();
}
