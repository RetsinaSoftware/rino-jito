//! The start of a module with a cache (pool cache design, part C): which
//! banks the feed covers, which the validator has to be asked for, whether
//! the gap since the cache was last complete is closed, and how far L, the
//! last complete rooted slot, may move.
//!
//! [`Start`] holds no account and no pool. The module feeds it the records
//! it gets and asks it what to request; what an account means stays with
//! the module.
//!
//! # The sequence
//!
//! 1. The module opens its cache, builds its pool set from the entries and
//!    subscribes ([`Start::new`] with L and the mark of the file,
//!    [`Start::on_subscribe_sent`]).
//! 2. `SUBSCRIPTION_ACTIVE` arrives. From then on a bank is *covered* if
//!    the `publish_ns` of its `created` event is later than that of the
//!    activation. Coverage belongs to a bank, never to a slot, and a bank
//!    that appears in any other way is not covered.
//! 3. [`Start::poll`] says to ask `GetChangedAccounts` from L. The reply
//!    names every bank the validator has above L. A bank it names as frozen
//!    is *answered*; one it names as not frozen is asked for by id once its
//!    `frozen` event is here; a bank that is not covered and shows up later
//!    is asked for by id as well. For every account of an answered bank
//!    that the module keeps, it calls [`Start::hold`] until the entry is
//!    stored.
//! 4. The module reads its whole pool set by key. This is the module's
//!    part: the list of changed accounts does not name closed accounts, so
//!    only the read by key finds them.
//! 5. [`Start::advance`] moves L, under the rules below. The module writes
//!    the new L to its file at once.
//! 6. After a `LOSS` of account writes or a `WRITES_TRUNCATED` the request
//!    of step 3 is made again from L.
//!
//! # When the gap is incomplete
//!
//! [`Gap::Incomplete`]: the pool set may lack pools, the module says so and
//! runs on, and L does not move until a complete fill is taken with
//! [`Start::fill_complete`]. It is the state
//!
//! - without L (no cache, a new or emptied file) and with the mark
//!   "entries missing" set, whatever the validator would answer;
//! - after a reply `NOT_AVAILABLE`, after three replies in a row that
//!   ended as `ABORTED`, and when a bank that had to be asked for by id is
//!   gone, unless the feed reported it dead or discarded;
//! - in a session without the request;
//! - when a bound of this type is hit;
//! - when the module cannot keep an account ([`Start::on_entry_missing`]).
//!   No fill ends that: it stands until the module is started again.
//!
//! A `LOSS` on the reply ring while a reply is open has the meaning of
//! `ABORTED`: the records of a reply carry no index, so the reply is
//! incomplete even if its last record still arrives. It is asked for again
//! and does not count toward the three.
//!
//! # The provisional slot P and a fill
//!
//! A fill comes from a snapshot archive of some slot A. It has every account
//! up to A, and nothing of what changed later. So while the gap is
//! incomplete the feed has to be followed as carefully as above an L, from a
//! slot that the archive is sure to reach:
//!
//! - **S** is 1 + the highest slot of any bank that was announced so far, by
//!   an event, a record or a reply, on whatever fork, or that the answer to a
//!   `GetBanks` names which was asked for after the activation and after the
//!   last loss ([`Start::needs_banks`]). The answer is needed because the
//!   `created` event of a bank may be what was lost. Every bank from S on is
//!   new, and the feed covers it. The archive must have at least slot S.
//! - **P** begins at S - 1 and moves by the rules for L below, with the same
//!   requests after a loss, asked from P. Everything above S - 1 and up to P
//!   is in the module's set. P is never written to the file.
//! - If the gap above P cannot be closed, for the reasons above, P is given
//!   up. It begins again with the next answer to a `GetBanks`, at a higher S.
//! - A fill counts when A is at least S and P has reached A. Then L is P.
//!
//! # When L moves
//!
//! To a rooted slot, and only if all of these hold:
//!
//! - **Chain.** Every rooted bank above L up to that slot is known, and
//!   each of them is answered, or covered and *clean*. The rooted banks
//!   are known up to the root of a complete reply from L, and from there
//!   along the parents of each bank that the feed reports rooted; a parent
//!   that is not known stops this until the next reply from L.
//! - **Clean.** A covered bank is clean if none of its records had
//!   `WRITES_TRUNCATED` or lacked its body, and no `LOSS` of account
//!   writes at or after its creation was delivered before the bank was
//!   *sealed*. A bank is sealed by the first "caught up to T" record with
//!   T later than the `publish_ns` of its `frozen` event: the runner then
//!   took every ring to its end in a sweep that began after the bank was
//!   frozen. The validator publishes every record of a bank completely
//!   before that bank's `frozen` event (design 37.2), so every record of
//!   the bank, and every loss among them, has been delivered by then.
//!   Without it a module could see a bank rooted, move L,
//!   and only then learn of a loss in it, because the runner reads bank
//!   events before the commit rings.
//! - **Caught up.** The `frozen` event of the bank at that slot was
//!   published before T of the newest "caught up" record. L passes an
//!   answered bank whose `frozen` event it never saw, but does not stop
//!   there.
//! - **Stored.** No key is held ([`Start::hold`]) for that slot or a lower
//!   one.
//!
//! # Cost
//!
//! A record costs what it changes: a bank event its bank, a root the
//! banks from the last known one up to it and those that go, a "caught
//! up" record the banks it seals, [`Start::advance`] the rooted banks from
//! L to the first one that stops it. Nothing looks at every bank tracked,
//! and every table is bounded. The tables whose entries come and go are
//! ordered maps, not hash maps: no call pays for a table being rebuilt.
//!
//! # No bank is lost without a word
//!
//! A bank that needs an answer leaves the queue of banks to ask for by id
//! only for its request, and it is in that queue at most once. A request
//! that is refused, that times out,
//! whose reply ends as `ABORTED` or is cut by a `LOSS` on the reply ring
//! puts the bank back at the front; a reply that names it as not frozen
//! queues it again. A queue that is full ([`MAX_BY_ID`]) makes the gap
//! incomplete ([`Incomplete::Bound`]): it does not grow and drops nothing
//! silently. A bank leaves without an answer only when the feed reports
//! it dead or discarded, or a root leaves it behind on a dropped fork.

use {
    crate::Pubkey,
    mev_api::{
        account_versions::LossScope,
        wire::{
            BankEvent, BankEventKind, BanksReplyView, ChangedReplyView, ChangedScope, TxCommitView,
        },
    },
    std::{
        collections::{BTreeMap, BTreeSet, VecDeque},
        ops::Bound,
    },
};

/// Banks tracked above L. More is [`Incomplete::Bound`].
pub const MAX_BANKS: usize = 8192;
/// Frozen banks listed to be sealed, those included that are gone and not
/// taken off the list yet.
pub const MAX_UNSEALED: usize = 2 * MAX_BANKS;
/// Banks waiting to be asked for by id.
pub const MAX_BY_ID: usize = 1024;
/// Keys held at once.
pub const MAX_HOLDS: usize = 1 << 20;
/// Replies in a row that may end as `ABORTED` before the gap is incomplete.
pub const MAX_ABORTED: u32 = 3;
/// A request without a complete reply after this long is made again.
pub const REPLY_TIMEOUT_NS: u64 = 5_000_000_000;
/// The least time between two requests after one failed, and between two
/// requests from L.
pub const RETRY_NS: u64 = 100_000_000;

/// Why the gap is incomplete. See the [module docs](self).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Incomplete {
    /// There is no L: no cache, or a file that never had a complete fill.
    NoStart,
    /// The file carries the mark "entries missing".
    EntriesMissing,
    /// The validator can no longer list the banks above L.
    NotAvailable,
    /// Replies kept ending as `ABORTED`.
    Aborted,
    /// A bank that had to be asked for by id was gone.
    BankGone,
    /// The session has no `GetChangedAccounts`.
    NoRequest,
    /// More banks or held keys than this type tracks.
    Bound,
    /// The module could not keep an account of the set: the file or its
    /// list of accounts is full ([`Start::on_entry_missing`]).
    NotKept,
}

/// Whether the pool set is known to be whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    /// The subscription is not active yet, or an answer is outstanding.
    Pending,
    /// Every bank seen so far is covered or answered.
    Complete,
    Incomplete(Incomplete),
}

/// What one record of a `GetChangedAccounts` reply was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Not the reply to the request that is out.
    Foreign,
    /// A record of the open reply. With `list`, its accounts are those a
    /// frozen bank at `slot` stored: the module calls [`Start::hold`] with
    /// that slot for each one it keeps.
    Record { slot: u64, list: bool },
    /// The last record of the reply, as `Record`, and how the reply ended.
    Last { slot: u64, list: bool, end: End },
}

/// How a reply ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Whole: every bank it named as frozen is answered.
    Complete,
    /// `ABORTED`; asked again unless it was the third in a row.
    Aborted,
    /// `NOT_AVAILABLE`: the gap is incomplete.
    NotAvailable,
}

/// Counters of a [`Start`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Requests from L, and by id, that the module sent.
    pub asked_from: u64,
    pub asked_by_id: u64,
    pub complete: u64,
    pub aborted: u64,
    /// Open replies given up for a `LOSS` on the reply ring.
    pub reply_losses: u64,
    pub timeouts: u64,
    /// Banks sealed clean, and sealed otherwise.
    pub sealed_clean: u64,
    pub sealed_unclean: u64,
    /// Banks answered by a reply.
    pub answered: u64,
    /// Roots whose chain down to the last known rooted bank had a bank
    /// without a known parent.
    pub broken_chains: u64,
    /// Times L moved.
    pub advances: u64,
    /// "Caught up" records seen.
    pub caught_up: u64,
    /// Times P began, and times it was given up.
    pub p_begun: u64,
    pub p_given_up: u64,
}

#[derive(Clone, Copy, Debug)]
struct Bank {
    slot: u64,
    /// `(slot, bank id)` of the parent, if known.
    parent: Option<(u64, u64)>,
    /// `publish_ns` of the `created` event; 0 if it was not seen.
    created_ns: u64,
    /// `publish_ns` of the `frozen` event; 0 if it was not seen.
    frozen_ns: u64,
    /// A record of it had `WRITES_TRUNCATED` or no body.
    truncated: bool,
    /// Sealed, and whether clean.
    sealed: Option<bool>,
    answered: bool,
    rooted: bool,
    /// A reply named it as not frozen; ask by id at its `frozen` event.
    wait_frozen: bool,
    /// In the queue of banks to ask for by id. At most once: every
    /// request costs one of the ten a second.
    queued: bool,
    /// Needs an answer: not covered, or covered and not clean, and not
    /// answered yet. Counted in `Start::open`.
    open: bool,
}

impl Bank {
    fn unknown(slot: u64) -> Self {
        Self {
            slot,
            parent: None,
            created_ns: 0,
            frozen_ns: 0,
            truncated: false,
            sealed: None,
            answered: false,
            rooted: false,
            wait_frozen: false,
            queued: false,
            open: false,
        }
    }

    fn ok(&self) -> bool {
        self.answered || self.sealed == Some(true)
    }
}

/// What [`Start::fill_complete`] says. Only [`Fill::Done`] changes anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fill {
    /// The set is whole and [`Start::last_complete_slot`] is P. The module
    /// writes that L to its file first and clears the mark after it.
    Done,
    /// P has not reached the slot of the fill, or has not begun: ask again
    /// after the next "caught up" record.
    NotReached,
    /// The fill ends below S: what changed between it and the first bank that
    /// the feed covers may be missing.
    BelowS,
    /// The module could not keep an account ([`Start::on_entry_missing`]). No
    /// fill helps until it is started again with more room.
    NotKept,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Named {
    Frozen { rooted: bool },
    NotFrozen,
    Gone,
    Discarded,
}

struct Asking {
    id: u64,
    scope: ChangedScope,
    at_ns: u64,
    /// The banks the reply has named so far.
    named: Vec<(u64, u64, Named)>,
}

/// The state of a start. See the [module docs](self).
pub struct Start {
    l: Option<u64>,
    /// P, while the gap is incomplete.
    p: Option<u64>,
    /// S of the newest P, 0 before the first one. No bank below it can be
    /// rooted above a P or an L of this start, so none is tracked.
    s: u64,
    /// The highest slot of any bank announced so far.
    highest_announced: u64,
    /// The `GetBanks` whose answer lets P begin: its id, and when it was
    /// asked. None is kept that was asked before a loss or the activation.
    banks_asked: Option<(u64, u64)>,
    banks_retry_at_ns: u64,
    incomplete: Option<Incomplete>,
    /// An account could not be kept.
    not_kept: bool,
    /// The `sub_version` sent last, and the `publish_ns` of its activation.
    sub_version: Option<u64>,
    active_ns: Option<u64>,
    /// `publish_ns` of the latest `LOSS` of account writes.
    last_loss_ns: u64,
    /// T of the newest "caught up" record.
    caught_up_ns: u64,
    banks: BTreeMap<u64, Bank>,
    /// Banks that are not rooted, by slot and id.
    by_slot: BTreeSet<(u64, u64)>,
    /// Rooted banks above L, slot to id.
    chain: BTreeMap<u64, u64>,
    /// Every rooted bank above L up to this slot is in `chain`.
    known_through: u64,
    /// Frozen banks that are not sealed, in the order of their events. At
    /// most [`MAX_UNSEALED`]; room for them is made at the start.
    unsealed: VecDeque<(u64, u64)>,
    by_id: VecDeque<(u64, u64)>,
    /// Banks named as not frozen whose `frozen` event is not here yet.
    waiting_frozen: usize,
    /// Banks tracked that need an answer and have none.
    open: usize,
    want_from_l: bool,
    /// A reply from L has been whole since the activation.
    answered_from_l: bool,
    asking: Option<Asking>,
    retry_at_ns: u64,
    aborted_in_a_row: u32,
    holds: BTreeMap<Pubkey, u64>,
    held_slots: BTreeMap<u64, u64>,
    /// The highest slot of a bank that is not covered.
    highest_uncovered: u64,
    counters: Counters,
}

impl Start {
    /// `last_complete_slot` and `entries_missing` are what the cache file
    /// says; `None` and `false` without a cache.
    pub fn new(last_complete_slot: Option<u64>, entries_missing: bool) -> Self {
        let incomplete = if entries_missing {
            Some(Incomplete::EntriesMissing)
        } else if last_complete_slot.is_none() {
            Some(Incomplete::NoStart)
        } else {
            None
        };
        Self {
            l: last_complete_slot,
            p: None,
            s: 0,
            highest_announced: 0,
            banks_asked: None,
            banks_retry_at_ns: 0,
            incomplete,
            not_kept: false,
            sub_version: None,
            active_ns: None,
            last_loss_ns: 0,
            caught_up_ns: 0,
            banks: BTreeMap::new(),
            by_slot: BTreeSet::new(),
            chain: BTreeMap::new(),
            known_through: last_complete_slot.unwrap_or(0),
            unsealed: VecDeque::with_capacity(MAX_UNSEALED),
            // One more than the bound: a request that is made again goes
            // back to the front whatever the queue holds.
            by_id: VecDeque::with_capacity(MAX_BY_ID.saturating_add(1)),
            waiting_frozen: 0,
            open: 0,
            want_from_l: false,
            answered_from_l: false,
            asking: None,
            retry_at_ns: 0,
            aborted_in_a_row: 0,
            holds: BTreeMap::new(),
            held_slots: BTreeMap::new(),
            highest_uncovered: 0,
            counters: Counters::default(),
        }
    }

    /// L as this start has it.
    pub fn last_complete_slot(&self) -> Option<u64> {
        self.l
    }

    /// P: the set has everything that changed from S up to this slot. `None`
    /// while the gap is not incomplete and while P waits to begin.
    pub fn provisional_slot(&self) -> Option<u64> {
        self.p
    }

    /// S, the least slot of an archive for a fill, while there is a P.
    pub fn fill_from_slot(&self) -> Option<u64> {
        self.p.map(|_| self.s)
    }

    /// L, or P while the gap is incomplete: the slot above which the rooted
    /// banks are followed.
    fn base(&self) -> Option<u64> {
        if self.incomplete.is_some() {
            self.p
        } else {
            self.l
        }
    }

    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// The highest slot of a bank seen that the feed does not cover.
    pub fn highest_uncovered_slot(&self) -> u64 {
        self.highest_uncovered
    }

    /// Whether the subscription sent last is active.
    pub fn is_active(&self) -> bool {
        self.active_ns.is_some()
    }

    /// [`Incomplete::NotKept`] goes before any other reason, because it is the
    /// one that a fill does not end.
    pub fn gap(&self) -> Gap {
        if self.not_kept {
            return Gap::Incomplete(Incomplete::NotKept);
        }
        if let Some(why) = self.incomplete {
            return Gap::Incomplete(why);
        }
        let open = !self.answered_from_l
            || self.want_from_l
            || self.asking.is_some()
            || self.waiting_frozen > 0
            || self.open > 0;
        if open { Gap::Pending } else { Gap::Complete }
    }

    /// The gap above L, or above P, cannot be closed. The first reason
    /// stands until a fill.
    fn fail(&mut self, why: Incomplete) {
        self.incomplete.get_or_insert(why);
        if self.p.take().is_some() {
            self.counters.p_given_up = self.counters.p_given_up.saturating_add(1);
        }
        self.banks_asked = None;
        self.forget_all();
    }

    /// Nothing that was seen of the banks so far is needed any more.
    fn forget_all(&mut self) {
        self.asking = None;
        self.want_from_l = false;
        self.aborted_in_a_row = 0;
        self.banks.clear();
        self.by_slot.clear();
        self.chain.clear();
        self.unsealed.clear();
        self.by_id.clear();
        self.waiting_frozen = 0;
        self.open = 0;
    }

    /// Whether the module is to ask `GetBanks` for the beginning of P. The
    /// module reports [`Start::banks_sent`] or [`Start::banks_not_sent`]. Not
    /// after [`Start::on_entry_missing`]: no fill is taken then.
    pub fn needs_banks(&mut self, now_ns: u64) -> bool {
        if self.incomplete.is_none()
            || self.not_kept
            || self.p.is_some()
            || self.active_ns.is_none()
        {
            return false;
        }
        if self
            .banks_asked
            .is_some_and(|(_, at_ns)| now_ns.saturating_sub(at_ns) >= REPLY_TIMEOUT_NS)
        {
            self.banks_asked = None;
            self.counters.timeouts = self.counters.timeouts.saturating_add(1);
        }
        self.banks_asked.is_none() && now_ns >= self.banks_retry_at_ns
    }

    /// The module sent a `GetBanks` under `query_id`, for P or for a purpose
    /// of its own: the answer to either lets P begin.
    pub fn banks_sent(&mut self, query_id: u64, now_ns: u64) {
        if self.incomplete.is_some() && self.p.is_none() {
            self.banks_asked = Some((query_id, now_ns));
            self.banks_retry_at_ns = now_ns.saturating_add(RETRY_NS);
        }
    }

    /// The `GetBanks` was refused: later again.
    pub fn banks_not_sent(&mut self, now_ns: u64) {
        self.banks_retry_at_ns = now_ns.saturating_add(RETRY_NS);
    }

    /// Whether `query_id` is of the `GetBanks` whose answer P waits for.
    pub fn awaits_banks(&self, query_id: u64) -> bool {
        self.banks_asked.is_some_and(|(id, _)| id == query_id)
    }

    /// Every bank that existed up to now is announced: P begins.
    fn begin(&mut self) {
        self.forget_all();
        self.banks_asked = None;
        let p = self.highest_announced;
        self.p = Some(p);
        self.s = p.saturating_add(1);
        self.known_through = p;
        self.answered_from_l = true;
        self.counters.p_begun = self.counters.p_begun.saturating_add(1);
    }

    /// The module found an account of the set that it cannot keep, or has
    /// one in the file that it cannot track. The file has its mark, which
    /// makes the next start incomplete; this says the same of the running
    /// one. L stays where it is, and no fill is taken.
    pub fn on_entry_missing(&mut self) {
        if !self.not_kept {
            self.not_kept = true;
            self.fail(Incomplete::NotKept);
        }
    }

    /// Frozen banks listed to be sealed by the next "caught up" record.
    pub fn unsealed(&self) -> usize {
        self.unsealed.len()
    }

    /// Lists a frozen bank to be sealed. A list at its bound first loses
    /// the banks that are gone. Those that are left are tracked, so they
    /// are [`MAX_BANKS`] at most and no bank goes that is still needed.
    fn list_unsealed(&mut self, frozen_ns: u64, bank_id: u64) {
        if self.unsealed.len() >= MAX_UNSEALED {
            let banks = &self.banks;
            self.unsealed.retain(|(frozen_ns, bank_id)| {
                banks
                    .get(bank_id)
                    .is_some_and(|bank| bank.frozen_ns == *frozen_ns && bank.sealed.is_none())
            });
        }
        self.unsealed.push_back((frozen_ns, bank_id));
    }

    /// The record of a bank, made if there is none. `None` for a bank below
    /// S, and if the bound is hit, which makes the gap incomplete.
    fn bank(&mut self, bank_id: u64, slot: u64) -> Option<&mut Bank> {
        self.highest_announced = self.highest_announced.max(slot);
        if slot < self.s {
            return None;
        }
        if !self.banks.contains_key(&bank_id) {
            if self.banks.len() >= MAX_BANKS {
                self.fail(Incomplete::Bound);
                return None;
            }
            self.banks.insert(bank_id, Bank::unknown(slot));
            self.by_slot.insert((slot, bank_id));
        }
        self.banks.get_mut(&bank_id)
    }

    fn forget(&mut self, bank_id: u64) {
        if let Some(bank) = self.banks.remove(&bank_id) {
            self.by_slot.remove(&(bank.slot, bank_id));
            if bank.wait_frozen {
                self.waiting_frozen = self.waiting_frozen.saturating_sub(1);
            }
            if bank.open {
                self.open = self.open.saturating_sub(1);
            }
        }
    }

    /// A bank that the feed does not cover, or covers with a loss, needs
    /// an answer: the gap is open until it has one or the bank is gone.
    fn need_answer(&mut self, bank_id: u64) {
        if let Some(bank) = self.banks.get_mut(&bank_id)
            && !bank.answered
            && !bank.open
        {
            bank.open = true;
            self.open = self.open.saturating_add(1);
        }
    }

    /// The bank has its answer.
    fn answer(&mut self, bank_id: u64) {
        let Some(bank) = self.banks.get_mut(&bank_id) else {
            return;
        };
        if !bank.answered {
            bank.answered = true;
            self.counters.answered = self.counters.answered.saturating_add(1);
        }
        if bank.open {
            bank.open = false;
            self.open = self.open.saturating_sub(1);
        }
        if bank.wait_frozen {
            bank.wait_frozen = false;
            self.waiting_frozen = self.waiting_frozen.saturating_sub(1);
        }
    }

    /// Puts a frozen bank that is neither answered nor clean in the queue
    /// of banks to ask for by id, unless it is there. A full queue makes
    /// the gap incomplete.
    fn queue(&mut self, bank_id: u64) {
        let Some(bank) = self.banks.get_mut(&bank_id) else {
            return;
        };
        if bank.queued || bank.answered {
            return;
        }
        if self.by_id.len() >= MAX_BY_ID {
            self.fail(Incomplete::Bound);
            return;
        }
        bank.queued = true;
        self.by_id.push_back((bank.slot, bank_id));
    }

    /// The module sent a `Subscribe` with this version. Until its
    /// `SUBSCRIPTION_ACTIVE` no bank is covered.
    pub fn on_subscribe_sent(&mut self, sub_version: u64) {
        self.sub_version = Some(sub_version);
        self.active_ns = None;
    }

    /// A `SUBSCRIPTION_ACTIVE` record. Only the one of the version sent
    /// last counts. Every bank created up to it is not covered, so the
    /// banks above L are asked for.
    pub fn on_subscription_active(&mut self, sub_version: u64, publish_ns: u64) {
        if self.sub_version != Some(sub_version) {
            return;
        }
        self.active_ns = Some(publish_ns);
        // Asked before it: a bank that the feed does not cover may be missing.
        self.banks_asked = None;
        self.banks_retry_at_ns = 0;
        // Once per activation: every bank seen that was created up to it
        // is not covered and needs an answer.
        let uncovered: Vec<(u64, u64)> = self
            .banks
            .iter()
            .filter(|(_, bank)| bank.created_ns <= publish_ns)
            .map(|(bank_id, bank)| (bank.slot, *bank_id))
            .collect();
        for (slot, bank_id) in uncovered {
            self.highest_uncovered = self.highest_uncovered.max(slot);
            self.need_answer(bank_id);
        }
        self.answered_from_l = false;
        self.want_from_l = true;
    }

    /// A `BANK_EVENT`.
    pub fn on_bank_event(&mut self, event: &BankEvent) {
        let (slot, bank_id, publish_ns) = (
            event.prefix.slot,
            event.prefix.bank_id,
            event.prefix.publish_ns,
        );
        match event.kind() {
            Some(BankEventKind::Created) => {
                let active = self.active_ns;
                let Some(bank) = self.bank(bank_id, slot) else {
                    return;
                };
                if bank.created_ns == 0 {
                    bank.created_ns = publish_ns;
                }
                if bank.parent.is_none() {
                    bank.parent = Some((event.parent_slot, event.parent_bank_id));
                }
                // Before the activation is here, it settles this itself.
                if active.is_some_and(|active| publish_ns <= active) {
                    self.highest_uncovered = self.highest_uncovered.max(slot);
                    self.need_answer(bank_id);
                }
            }
            Some(BankEventKind::Frozen) => {
                let active = self.active_ns;
                let Some(bank) = self.bank(bank_id, slot) else {
                    return;
                };
                if bank.frozen_ns != 0 {
                    return;
                }
                bank.frozen_ns = publish_ns;
                let named = bank.wait_frozen;
                bank.wait_frozen = false;
                // `created` comes first on the events ring: without it
                // here, the bank is not covered.
                let uncovered = active.is_some_and(|active| bank.created_ns <= active);
                self.list_unsealed(publish_ns, bank_id);
                if named {
                    self.waiting_frozen = self.waiting_frozen.saturating_sub(1);
                }
                if uncovered {
                    self.highest_uncovered = self.highest_uncovered.max(slot);
                    self.need_answer(bank_id);
                }
                if named || uncovered {
                    // Asked for by id at once: a reply said it was not
                    // frozen, or no reply from L may ever name it.
                    self.queue(bank_id);
                }
            }
            Some(BankEventKind::Rooted) => self.on_rooted(bank_id, slot),
            Some(BankEventKind::Dead | BankEventKind::Discarded) => self.forget(bank_id),
            None => {}
        }
    }

    /// A bank is rooted: it and its ancestors above the last known rooted
    /// bank join the chain, and every other bank at or below its slot goes.
    fn on_rooted(&mut self, bank_id: u64, slot: u64) {
        let Some(bank) = self.bank(bank_id, slot) else {
            return;
        };
        bank.rooted = true;
        if self.base().is_some() && slot > self.known_through {
            let mut found: Vec<(u64, u64)> = Vec::new();
            let mut connected = false;
            let mut at = Some((slot, bank_id));
            // A child's slot is above its parent's, so this ends.
            while let Some((at_slot, at_id)) = at {
                if at_slot <= self.known_through {
                    connected = true;
                    break;
                }
                if self.chain.get(&at_slot) == Some(&at_id) {
                    // Walked before, and it did not connect then.
                    break;
                }
                let Some(bank) = self.banks.get(&at_id).filter(|bank| bank.slot == at_slot) else {
                    break;
                };
                found.push((at_slot, at_id));
                // Without a parent the walk ends here, not connected.
                at = bank
                    .parent
                    .filter(|(parent_slot, _)| *parent_slot < at_slot);
            }
            for (chain_slot, chain_id) in found {
                self.chain.insert(chain_slot, chain_id);
                self.by_slot.remove(&(chain_slot, chain_id));
                let Some(bank) = self.banks.get_mut(&chain_id) else {
                    continue;
                };
                bank.rooted = true;
                // Rooted is frozen. One whose `frozen` event never came
                // is never sealed, so it is asked for now.
                let ask = !bank.ok() && bank.frozen_ns == 0;
                if bank.created_ns == 0 {
                    self.highest_uncovered = self.highest_uncovered.max(chain_slot);
                }
                if ask {
                    self.need_answer(chain_id);
                    self.queue(chain_id);
                }
            }
            if connected {
                self.known_through = slot;
            } else {
                self.counters.broken_chains = self.counters.broken_chains.saturating_add(1);
                self.want_from_l = true;
            }
        }
        // Whatever else is at or below the root's slot cannot be rooted.
        while let Some((gone_slot, gone_id)) = self
            .by_slot
            .first()
            .copied()
            .filter(|(gone_slot, _)| *gone_slot <= slot)
        {
            self.by_slot.remove(&(gone_slot, gone_id));
            if self.chain.get(&gone_slot) != Some(&gone_id) {
                self.forget(gone_id);
            }
        }
    }

    /// A `BANKS_REPLY` record: the parents of banks that existed before
    /// the feed covered them. With the last record of a whole reply that
    /// [`Start::awaits_banks`], P begins.
    pub fn on_banks_reply(&mut self, reply: &BanksReplyView<'_>) {
        let fixed = &reply.fixed;
        self.highest_announced = self.highest_announced.max(fixed.root_slot);
        for entry in reply.banks() {
            let Some(bank) = self.bank(entry.bank_id, entry.slot) else {
                continue;
            };
            if bank.parent.is_none() && entry.parent_slot < entry.slot {
                bank.parent = Some((entry.parent_slot, entry.parent_bank_id));
            }
        }
        if !self.awaits_banks(fixed.query_id) {
            return;
        }
        if fixed.aborted() || fixed.bank_not_found() {
            self.banks_asked = None;
        } else if !fixed.more() {
            self.begin();
        }
    }

    /// A `TX_COMMIT` record. One that lost writes, or its body, makes its
    /// bank unclean, and the banks above L are asked for again.
    pub fn on_tx_commit(&mut self, commit: &TxCommitView<'_>) {
        let fixed = &commit.fixed;
        if !fixed.writes_truncated() && !fixed.body_omitted() {
            return;
        }
        if let Some(bank) = self.bank(fixed.prefix.bank_id, fixed.prefix.slot) {
            bank.truncated = true;
            let late = bank.sealed == Some(true);
            if late {
                // A late record of a sealed bank: it was not clean.
                bank.sealed = Some(false);
            }
            self.want_from_l = true;
            if late {
                let bank_id = fixed.prefix.bank_id;
                self.need_answer(bank_id);
                self.queue(bank_id);
            }
        }
    }

    /// A `LOSS` record of `scope`, published (by the runner) at
    /// `publish_ns`.
    pub fn on_loss(&mut self, scope: LossScope, publish_ns: u64) {
        let (accounts, replies) = match scope {
            LossScope::Accounts => (true, false),
            LossScope::Replies => (false, true),
            LossScope::AccountsAndReplies => (true, true),
            // Events contention loses publishes of rings 2 and 3, never of
            // the reply ring.
            LossScope::TopologyAndAccounts => (true, false),
            LossScope::Topology | LossScope::Metrics | LossScope::Deshred => (false, false),
        };
        if !matches!(scope, LossScope::Metrics | LossScope::Deshred) {
            // An event that was lost may be that of a bank which the answer
            // on its way does not name, or a part of that answer is gone.
            self.banks_asked = None;
        }
        if accounts {
            // Every bank created up to now that is not sealed is unclean.
            self.last_loss_ns = self.last_loss_ns.max(publish_ns);
            self.want_from_l = true;
        }
        if replies && let Some(asking) = self.asking.take() {
            // As `ABORTED`: whatever arrives of that reply is not whole.
            self.counters.reply_losses = self.counters.reply_losses.saturating_add(1);
            self.again(asking.scope);
        }
    }

    /// Makes a request again that got no whole reply. A bank goes back
    /// to the front of the queue, whatever the queue holds: it is not
    /// lost for want of room. One that the feed reported dead or
    /// discarded meanwhile, or that a root left behind, is not tracked
    /// any more and needs no answer.
    fn again(&mut self, scope: ChangedScope) {
        match scope {
            ChangedScope::FromSlot(_) => self.want_from_l = true,
            ChangedScope::Bank { slot, bank_id } => {
                if let Some(bank) = self.banks.get_mut(&bank_id)
                    && !bank.queued
                    && !bank.answered
                {
                    bank.queued = true;
                    self.by_id.push_front((slot, bank_id));
                }
            }
        }
    }

    /// A "caught up to T" record of the runner: a sweep that began at T or
    /// later took every ring to its end. Seals the banks frozen before T.
    pub fn on_caught_up(&mut self, t_ns: u64) {
        self.counters.caught_up = self.counters.caught_up.saturating_add(1);
        self.caught_up_ns = self.caught_up_ns.max(t_ns);
        while let Some((frozen_ns, bank_id)) = self
            .unsealed
            .front()
            .copied()
            .filter(|(frozen_ns, _)| *frozen_ns < t_ns)
        {
            self.unsealed.pop_front();
            let (active, last_loss) = (self.active_ns, self.last_loss_ns);
            let Some(bank) = self
                .banks
                .get_mut(&bank_id)
                .filter(|bank| bank.frozen_ns == frozen_ns && bank.sealed.is_none())
            else {
                continue;
            };
            let covered = active.is_some_and(|active| bank.created_ns > active);
            let clean = covered && bank.created_ns > last_loss && !bank.truncated;
            bank.sealed = Some(clean);
            let slot = bank.slot;
            if !covered {
                self.highest_uncovered = self.highest_uncovered.max(slot);
            }
            if clean {
                self.counters.sealed_clean = self.counters.sealed_clean.saturating_add(1);
            } else {
                self.counters.sealed_unclean = self.counters.sealed_unclean.saturating_add(1);
                self.need_answer(bank_id);
                self.queue(bank_id);
            }
        }
    }

    /// What to ask now, if anything. The module makes the request and
    /// reports [`Start::sent`] or [`Start::not_sent`].
    pub fn poll(&mut self, now_ns: u64) -> Option<ChangedScope> {
        self.active_ns?;
        let from = self.base()?;
        if let Some(asking) = &self.asking {
            if now_ns.saturating_sub(asking.at_ns) < REPLY_TIMEOUT_NS {
                return None;
            }
            let scope = asking.scope;
            self.asking = None;
            self.counters.timeouts = self.counters.timeouts.saturating_add(1);
            self.retry_at_ns = now_ns.saturating_add(RETRY_NS);
            self.again(scope);
        }
        if now_ns < self.retry_at_ns {
            return None;
        }
        if self.want_from_l {
            return Some(ChangedScope::FromSlot(from));
        }
        while let Some((slot, bank_id)) = self.by_id.pop_front() {
            // Out of the queue: from here its request holds it, and
            // `again` puts it back if that gets no whole reply.
            let Some(bank) = self.banks.get_mut(&bank_id) else {
                // Gone with a fork that was dropped.
                continue;
            };
            bank.queued = false;
            if !bank.answered {
                return Some(ChangedScope::Bank { slot, bank_id });
            }
            // Answered meanwhile by a reply from L.
        }
        None
    }

    /// The request [`Start::poll`] named was sent under `query_id`.
    pub fn sent(&mut self, query_id: u64, scope: ChangedScope, now_ns: u64) {
        match scope {
            ChangedScope::FromSlot(_) => {
                self.want_from_l = false;
                self.counters.asked_from = self.counters.asked_from.saturating_add(1);
                // Not again before this, whatever asks for it.
                self.retry_at_ns = now_ns.saturating_add(RETRY_NS);
            }
            ChangedScope::Bank { .. } => {
                self.counters.asked_by_id = self.counters.asked_by_id.saturating_add(1);
            }
        }
        self.asking = Some(Asking {
            id: query_id,
            scope,
            at_ns: now_ns,
            named: Vec::new(),
        });
    }

    /// The request [`Start::poll`] named was refused. `unavailable`: the
    /// session has no such request, so the gap is incomplete. Otherwise
    /// it is tried again later.
    pub fn not_sent(&mut self, scope: ChangedScope, unavailable: bool, now_ns: u64) {
        if unavailable {
            self.fail(Incomplete::NoRequest);
            return;
        }
        self.retry_at_ns = now_ns.saturating_add(RETRY_NS);
        self.again(scope);
    }

    /// One `CHANGED_REPLY` record.
    pub fn on_changed_reply(&mut self, reply: &ChangedReplyView<'_>, now_ns: u64) -> Reply {
        let fixed = &reply.fixed;
        let Some(asking) = self
            .asking
            .as_mut()
            .filter(|asking| asking.id == fixed.query_id)
        else {
            return Reply::Foreign;
        };
        let mut slot = 0;
        let mut list = false;
        if let Some((bank_slot, bank_id)) = fixed.bank() {
            let named = if fixed.gone() {
                Named::Gone
            } else if fixed.discarded() {
                Named::Discarded
            } else if fixed.not_frozen() {
                Named::NotFrozen
            } else {
                Named::Frozen {
                    rooted: fixed.rooted(),
                }
            };
            slot = bank_slot;
            list = matches!(named, Named::Frozen { .. });
            // The accounts of a bank may go on in the next record.
            if asking.named.last().map(|(_, id, _)| *id) != Some(bank_id) {
                if asking.named.len() >= MAX_BANKS {
                    self.fail(Incomplete::Bound);
                    return Reply::Foreign;
                }
                asking.named.push((bank_slot, bank_id, named));
            }
        }
        if fixed.more() {
            return Reply::Record { slot, list };
        }
        let Some(asking) = self.asking.take() else {
            return Reply::Foreign;
        };
        let end = if fixed.not_available() {
            self.fail(Incomplete::NotAvailable);
            End::NotAvailable
        } else if fixed.aborted() {
            self.counters.aborted = self.counters.aborted.saturating_add(1);
            self.aborted_in_a_row = self.aborted_in_a_row.saturating_add(1);
            if self.aborted_in_a_row >= MAX_ABORTED {
                self.fail(Incomplete::Aborted);
            } else {
                self.retry_at_ns = now_ns.saturating_add(RETRY_NS);
                self.again(asking.scope);
            }
            End::Aborted
        } else {
            self.aborted_in_a_row = 0;
            self.counters.complete = self.counters.complete.saturating_add(1);
            self.complete(&asking, fixed.root_slot, now_ns);
            End::Complete
        };
        Reply::Last { slot, list, end }
    }

    /// A reply was whole: what it named counts.
    fn complete(&mut self, asking: &Asking, root_slot: u64, now_ns: u64) {
        let from_l = matches!(asking.scope, ChangedScope::FromSlot(_));
        let floor = self.base().unwrap_or(0);
        for (slot, bank_id, named) in asking.named.iter().copied() {
            match named {
                Named::Frozen { rooted } => {
                    if slot < self.s || (rooted && slot <= floor) {
                        continue;
                    }
                    let Some(bank) = self.bank(bank_id, slot) else {
                        return;
                    };
                    bank.rooted |= rooted;
                    self.answer(bank_id);
                    if rooted {
                        self.chain.insert(slot, bank_id);
                        self.by_slot.remove(&(slot, bank_id));
                    }
                }
                Named::NotFrozen => {
                    if slot < self.s {
                        continue;
                    }
                    let Some(bank) = self.bank(bank_id, slot) else {
                        return;
                    };
                    if bank.answered {
                        continue;
                    }
                    let seen_frozen = bank.frozen_ns != 0;
                    if !seen_frozen && !bank.wait_frozen {
                        bank.wait_frozen = true;
                        self.waiting_frozen = self.waiting_frozen.saturating_add(1);
                    }
                    self.need_answer(bank_id);
                    if seen_frozen {
                        // Its `frozen` event is here already: ask again,
                        // a little later.
                        self.retry_at_ns = self.retry_at_ns.max(now_ns.saturating_add(RETRY_NS));
                        self.queue(bank_id);
                    }
                }
                Named::Gone => {
                    // Asked for by id and no longer there. A bank the feed
                    // reported dead or discarded, or one that a root left
                    // behind, is no longer tracked and does not matter.
                    if self.banks.get(&bank_id).is_some_and(|bank| !bank.ok()) {
                        self.fail(Incomplete::BankGone);
                        return;
                    }
                }
                Named::Discarded => self.forget(bank_id),
            }
        }
        if from_l {
            // The reply named every rooted bank above the slot asked
            // from, up to its root; L has not gone back since.
            self.known_through = self.known_through.max(root_slot);
            self.answered_from_l = true;
            // Once per reply from L: a frozen bank that needs an answer
            // and was not named (it was not in bank forks, or no longer)
            // is asked for by id.
            let frozen: Vec<u64> = self
                .banks
                .iter()
                .filter(|(_, bank)| bank.open && !bank.queued && bank.frozen_ns != 0)
                .map(|(bank_id, _)| *bank_id)
                .collect();
            for bank_id in frozen {
                self.queue(bank_id);
            }
        }
    }

    /// The module keeps an account that a record of bank `slot` named and
    /// has not stored its entry yet. L does not reach `slot` while the key
    /// is held. A second hold of a key keeps the lower slot.
    pub fn hold(&mut self, key: &Pubkey, slot: u64) {
        match self.holds.get(key).copied() {
            Some(held) if held <= slot => return,
            Some(held) => self.unhold(held),
            None => {
                if self.holds.len() >= MAX_HOLDS {
                    self.fail(Incomplete::Bound);
                    return;
                }
            }
        }
        self.holds.insert(*key, slot);
        let count = self.held_slots.entry(slot).or_insert(0);
        *count = count.saturating_add(1);
    }

    fn unhold(&mut self, slot: u64) {
        if let Some(count) = self.held_slots.get_mut(&slot) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.held_slots.remove(&slot);
            }
        }
    }

    /// The entry of `key` is stored, or the module does not keep it after
    /// all.
    pub fn release(&mut self, key: &Pubkey) {
        if let Some(slot) = self.holds.remove(key) {
            self.unhold(slot);
        }
    }

    /// Keys held.
    pub fn held(&self) -> usize {
        self.holds.len()
    }

    /// The slot `key` is held for, if it is held.
    pub fn held_slot(&self, key: &Pubkey) -> Option<u64> {
        self.holds.get(key).copied()
    }

    /// The lowest slot any key is held for.
    pub fn lowest_held_slot(&self) -> Option<u64> {
        self.held_slots.first_key_value().map(|(slot, _)| *slot)
    }

    /// The held key after `key`, and from the last one the first, with the
    /// slot it is held for: to go through them a few at a time.
    pub fn held_after(&self, key: &Pubkey) -> Option<(Pubkey, u64)> {
        self.holds
            .range((Bound::Excluded(*key), Bound::Unbounded))
            .next()
            .or_else(|| self.holds.first_key_value())
            .map(|(key, slot)| (*key, *slot))
    }

    /// Moves L as far as the rules allow and returns the new value, which
    /// the module writes to its file at once. `None` if L stays. While the gap
    /// is incomplete it moves P instead and returns `None`.
    pub fn advance(&mut self) -> Option<u64> {
        self.advance_to(u64::MAX)
    }

    /// The same, but not above slot `limit`: a module that still has to read
    /// its accounts for a bank above it says so here.
    pub fn advance_to(&mut self, limit: u64) -> Option<u64> {
        let from = self.base()?;
        let stored_below = self
            .held_slots
            .first_key_value()
            .map_or(u64::MAX, |(slot, _)| *slot);
        let mut to = None;
        for (slot, bank_id) in &self.chain {
            if *slot > limit || *slot > self.known_through || *slot >= stored_below {
                break;
            }
            let Some(bank) = self.banks.get(bank_id).filter(|bank| bank.ok()) else {
                // L never passes a bank that is neither answered nor
                // covered and clean.
                break;
            };
            if bank.frozen_ns != 0 && bank.frozen_ns < self.caught_up_ns {
                to = Some(*slot);
            }
        }
        let to = to.filter(|to| *to > from)?;
        while let Some((slot, bank_id)) = self
            .chain
            .first_key_value()
            .map(|(slot, bank_id)| (*slot, *bank_id))
            .filter(|(slot, _)| *slot <= to)
        {
            self.chain.remove(&slot);
            self.forget(bank_id);
        }
        if self.incomplete.is_some() {
            self.p = Some(to);
            return None;
        }
        self.l = Some(to);
        self.counters.advances = self.counters.advances.saturating_add(1);
        Some(to)
    }

    /// A complete fill from an archive of slot `slot` (design part D): the
    /// module has stored every entry of it. Only [`Fill::Done`] changes
    /// anything. Without an incomplete gap there is nothing to fill, and it is
    /// `Done` as it stands.
    pub fn fill_complete(&mut self, slot: u64) -> Fill {
        if self.not_kept {
            return Fill::NotKept;
        }
        if self.incomplete.is_none() {
            return Fill::Done;
        }
        let Some(p) = self.p else {
            return Fill::NotReached;
        };
        if slot < self.s {
            return Fill::BelowS;
        }
        if p < slot {
            return Fill::NotReached;
        }
        // The banks above P, what is asked and what is held stay: they are
        // now above L.
        self.incomplete = None;
        self.l = self.p.take();
        Fill::Done
    }

    /// TEST ONLY: the set is taken as whole up to `slot`, or up to the highest
    /// bank that the feed does not cover if that is above it. Returns the L of
    /// it. For tests that have no archive, on a ledger of which they know that
    /// it has no account of the set.
    #[cfg(feature = "test-args")]
    pub fn test_only_assume_whole(&mut self, slot: u64) -> Option<u64> {
        if self.active_ns.is_none() || self.not_kept {
            return None;
        }
        let slot = slot.max(self.highest_uncovered);
        self.incomplete = None;
        self.p = None;
        self.banks_asked = None;
        self.l = Some(slot);
        self.known_through = slot;
        self.asking = None;
        self.want_from_l = false;
        self.answered_from_l = true;
        self.aborted_in_a_row = 0;
        let below: Vec<u64> = self
            .by_slot
            .range(..=(slot, u64::MAX))
            .map(|(_, bank_id)| *bank_id)
            .collect();
        for bank_id in below {
            self.answer(bank_id);
        }
        while let Some((chain_slot, bank_id)) = self
            .chain
            .first_key_value()
            .map(|(chain_slot, bank_id)| (*chain_slot, *bank_id))
            .filter(|(chain_slot, _)| *chain_slot <= slot)
        {
            self.chain.remove(&chain_slot);
            self.forget(bank_id);
        }
        Some(slot)
    }
}
