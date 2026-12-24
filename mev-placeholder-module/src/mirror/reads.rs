//! What the mirror reads by key, from which bank, and when a read counts.
//!
//! **Where.** Every read names a frozen bank F, normally the newest. A
//! frozen bank does not change, so the reply is exact whether F is rooted
//! or not, and [`AccountVersions`] trusts the account in F and in every
//! bank after it whose records are all here. Reading at the root instead
//! would leave every account untrusted until the root has come up to the
//! newest bank, some 13 seconds later.
//!
//! **The read of every key** ([`Mirror::read_pass`]) follows an activation,
//! a loss of account writes or events, a rebuilt tree and a bank that lost
//! its list of writes. Its *target* is the highest short bank (see the
//! [module docs](super)) when it begins, and it stays: every key is read from
//! frozen banks at or above it. The first of them is there after about one
//! slot. A long read goes on in newer frozen banks of the same chain. A key
//! that is trusted in F already, because the feed brought it, is not read.
//! The configured accounts come first, then the keys of the cache file, then
//! the accounts found since. A bank that becomes short meanwhile is the
//! target of the next read; the running one goes on, so that short banks
//! that keep coming cannot keep it from its end.
//!
//! **Named keys** ([`Mirror::read_named`]). A record that names an account
//! without all of its data, or without the body of its transaction, says
//! which key is untrusted from its bank on, and only that key is read, from
//! the next frozen bank after it. So is an account that a record or a list
//! of changed accounts brought, unless the feed has made it trusted by
//! then. If the bank that answered is dropped, so is the answer, and the
//! key is named again at the root; a key named by a bank that is dropped
//! is named there too.
//!
//! **At the root.** What was read above the root is true for F and may never
//! be rooted. A read that has ended is *finished* ([`Mirror::poll_finished`])
//! when the last bank it used is rooted; then all of them are. From then on
//! the short banks up to its target are made good (`through`), and L may
//! pass them: it stops before the first short bank above `through`
//! ([`Mirror::l_limit`]). A read whose bank is dropped counts for nothing,
//! and the keys are read again. When no short bank is left, every key is
//! looked at once at the root ([`Mirror::poll_root`]); one that is not known
//! there is read again. Until then the read is *owed* and the mirror is not
//! settled.
//!
//! **A loss that is reported late.** A key is left out of a read because the
//! feed made it trusted. A loss or a cut list of writes that is delivered
//! after that can end this trust for the very bank that was read. Everything
//! published before T is delivered with the record "caught up to T", the
//! losses included. So what was concluded after the last such T is taken
//! back by a loss ([`Mirror::take_back`]). This is about L only: without
//! such a record a read still goes on to its end, and its keys are trusted
//! at the tip, but it makes nothing good.

use {super::*, mev_api::account_versions::Resolved, std::time::Duration};

/// Accounts one callback looks at, for each of the things done here.
pub(crate) const MAX_LOOKED: usize = 256;
/// Named keys waiting for a read. One more causes a read of every key.
pub(crate) const MAX_NAMED: usize = if cfg!(test) { 64 } else { MAX_DISCOVERED };
/// Accounts one callback counts for `tip_trusted`.
const COUNTED: usize = 64;
/// The least time between two counts, and between two lines of the log
/// about a read.
const COUNT_PERIOD_NS: u64 = 1_000_000_000;
/// How long an open read goes back for a loss without getting any further.
const GO_BACK_NS: u64 = 1_000_000_000;
/// Reads that have ended and wait for the root. With one more the last two
/// count as the later one.
const MAX_FINISHED: usize = 64;
/// Separate short banks that are kept. With one more the two highest, and
/// all between them, count as short.
const MAX_SHORT: usize = 1024;

/// What the outstanding `GetAccounts` is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum For {
    /// Read `pass` of every key, which goes on at `end`.
    Pass { pass: u64, end: usize },
    /// Keys that a record or a list named.
    Named,
    /// Accounts in doubt, at the root.
    Doubt,
    /// `SLOT_HASHES` sysvar read at the root for fill ledger verification.
    SlotHashes,
}

/// The time since the keys stopped being trusted.
#[derive(Clone, Copy, Debug)]
struct Recovery {
    why: &'static str,
    since_ns: u64,
    /// When the first key was trusted at the tip.
    first_ns: Option<u64>,
    read: u64,
}

/// A read of every key that is to be made.
#[derive(Clone, Copy, Debug)]
struct Due {
    why: &'static str,
    since_ns: u64,
    /// For a bank of which not every write is known.
    short: bool,
}

/// A read of every key that has ended, and waits for the root.
#[derive(Clone, Copy, Debug)]
struct Finished {
    /// The short banks up to this slot are made good by it.
    target: u64,
    /// The last bank it used. The others are before it on the chain.
    top: (u64, u64),
    at_ns: u64,
}

/// State of the reads by key. See the [module docs](self).
#[derive(Debug)]
pub(super) struct Reads {
    /// The frozen banks that can be read, newest first, and whether the
    /// tree has changed since.
    frozen: Vec<(u64, u64)>,
    stale: bool,

    /// The next read of every key.
    due: Option<Due>,
    /// One is open, its number, its next key and its target.
    open: bool,
    pass: u64,
    cursor: usize,
    target: u64,
    /// The bank it read last.
    bank: Option<(u64, u64)>,
    /// When `cursor` moved last, what it was at the last T of a "caught up"
    /// record after that, and since when it was that.
    moved_ns: u64,
    sure_cursor: Option<usize>,
    sure_at_ns: u64,
    /// What the open read finds makes no short bank good: a loss came, and
    /// it is not known which keys were passed over before.
    void: bool,
    /// The slot of the highest bank that named a key this read is for,
    /// because there was no room to keep it. It has to be read from there
    /// or above.
    from_slot: u64,

    /// Reads that have ended, in their order.
    finished: VecDeque<Finished>,
    /// The banks may have changed, or a read has ended, since `finished`
    /// was looked at.
    finished_due: bool,
    /// Every short bank of the rooted chain up to this slot is made good,
    /// when the read that did it had ended, and the same by the reads that
    /// had ended before the newest T. No loss takes that back: it was sure
    /// before its bank was rooted.
    through: Option<u64>,
    through_ns: u64,
    sure_through: Option<u64>,
    /// The newest T.
    sure_ns: u64,
    /// The short banks that are not made good for sure: from and to slots.
    short: BTreeMap<u64, u64>,
    /// Frozen banks of which a loss may still be reported: the time of the
    /// `frozen` event and the slot, in the order of the events.
    unsealed: VecDeque<(u64, u64)>,

    /// Every key is to be looked at once at the root, whether that is for
    /// a short bank, how far the look has come, and whether it found one
    /// that is unknown.
    at_root: bool,
    owed: bool,
    rooted: usize,
    unknown: bool,
    /// Keys whose last read brought no data to trust: longer than a reply,
    /// or without room here. Reading them again would bring the same.
    read_in_vain: HashSet<Pubkey>,

    /// Keys to read from a frozen bank at or after the one named, by bank
    /// id, with its slot.
    named: BTreeMap<u64, (u64, BTreeSet<Pubkey>)>,
    named_len: usize,
    /// Named keys that a frozen bank above the root has answered, or where
    /// they were known, by that bank. If it is dropped they are named
    /// again, at the root. Without room for one, every key is read again
    /// when a bank is dropped.
    answered: BTreeMap<u64, (u64, Vec<Pubkey>)>,
    answered_len: usize,
    answered_full: bool,
    /// Some of the named keys may be readable. `false` until a bank freezes.
    ready: bool,
    /// Whose turn it is if both have something to read.
    named_first: bool,

    /// The keys of the outstanding request, and for [`For::Named`] the
    /// bank of each.
    asked: Vec<Pubkey>,
    asked_for: Vec<(u64, u64)>,

    /// The held keys are to be looked at, how many are left, and the last.
    held_due: bool,
    held_left: usize,
    held_at: Pubkey,

    attached: bool,
    recovery: Option<Recovery>,
    say: Option<String>,
    said_ns: Option<u64>,

    /// The count of trusted keys: in which bank, how far, and the sum.
    count_bank: Option<(u64, u64)>,
    count_at: usize,
    count: u64,
    count_from_ns: u64,
}

impl Default for Reads {
    fn default() -> Self {
        Self {
            frozen: Vec::new(),
            stale: true,
            // Nothing was read yet.
            due: Some(Due {
                why: "attach",
                since_ns: 0,
                short: true,
            }),
            open: false,
            pass: 0,
            cursor: 0,
            target: 0,
            bank: None,
            moved_ns: 0,
            sure_cursor: None,
            sure_at_ns: 0,
            void: false,
            from_slot: 0,
            finished: VecDeque::new(),
            finished_due: false,
            through: None,
            through_ns: 0,
            sure_through: None,
            sure_ns: 0,
            short: BTreeMap::from([(0, 0)]),
            unsealed: VecDeque::new(),
            at_root: true,
            owed: true,
            rooted: 0,
            unknown: false,
            read_in_vain: HashSet::new(),
            named: BTreeMap::new(),
            named_len: 0,
            answered: BTreeMap::new(),
            answered_len: 0,
            answered_full: false,
            ready: false,
            named_first: false,
            asked: Vec::new(),
            asked_for: Vec::new(),
            held_due: false,
            held_left: 0,
            held_at: [0; 32],
            attached: false,
            recovery: None,
            say: None,
            said_ns: None,
            count_bank: None,
            count_at: 0,
            count: 0,
            count_from_ns: 0,
        }
    }
}

impl Reads {
    /// The tree changed: banks may have frozen or gone, or are rooted.
    pub(super) fn banks_changed(&mut self) {
        self.stale = true;
        self.finished_due = true;
    }

    pub(super) fn owed(&self) -> bool {
        self.owed
    }

    /// A read of every key is open, or is to be made.
    pub(super) fn is_open(&self) -> bool {
        self.open || self.due.is_some()
    }

    /// The banks from slot `from` to slot `to` are short.
    pub(super) fn short(&mut self, from: u64, to: u64) {
        if self.sure_through >= Some(to) {
            return;
        }
        let held = self.short.entry(from).or_insert(to);
        *held = to.max(*held);
        if self.short.len() > MAX_SHORT
            && let Some((_, last)) = self.short.pop_last()
            && let Some(mut entry) = self.short.last_entry()
        {
            let to = last.max(*entry.get());
            entry.insert(to);
        }
    }

    /// The highest slot up to which no bank is short, but those that are
    /// made good. `None` if nothing is yet.
    fn limit(&self) -> Option<u64> {
        let mut limit = Some(u64::MAX);
        for (from, to) in &self.short {
            if self.through < Some(*to) {
                let below = match self.through {
                    Some(through) if through >= *from => Some(through),
                    _ => from.checked_sub(1),
                };
                limit = limit.min(below);
            }
        }
        limit
    }

    /// Everything published before `t_ns` is delivered.
    pub(super) fn caught_up(&mut self, t_ns: u64) {
        self.sure_ns = self.sure_ns.max(t_ns);
        if self.open && self.moved_ns < t_ns && self.sure_cursor != Some(self.cursor) {
            self.sure_cursor = Some(self.cursor);
            self.sure_at_ns = t_ns;
        }
        while self.unsealed.front().is_some_and(|(ns, _)| *ns < t_ns) {
            self.unsealed.pop_front();
        }
        if self.through_ns < t_ns {
            self.sure_up_to(self.through);
        }
    }

    /// No loss can take back any more that the short banks up to `through`
    /// are made good.
    fn sure_up_to(&mut self, through: Option<u64>) {
        if through > self.sure_through {
            self.sure_through = through;
            self.short.retain(|_, to| Some(*to) > through);
        }
    }

    /// A bank is frozen: every record of it was published before `ns`.
    pub(super) fn frozen(&mut self, ns: u64, slot: u64) {
        self.unsealed.push_back((ns, slot));
        if self.unsealed.len() > MAX_SHORT
            && let Some((_, first)) = self.unsealed.pop_front()
            && let Some((_, second)) = self.unsealed.front_mut()
        {
            *second = first.min(*second);
        }
    }

    /// The lowest slot of a frozen bank of which a loss may still come.
    pub(super) fn lowest_unsealed(&self) -> Option<u64> {
        self.unsealed.iter().map(|(_, slot)| *slot).min()
    }

    fn moved_to(&mut self, cursor: usize, now: u64) {
        self.cursor = cursor;
        self.moved_ns = now;
    }

    /// Held keys may be decided now.
    pub(super) fn held_due(&mut self) {
        self.held_due = true;
    }
}

impl Mirror {
    /// The time of the first callback, for the log.
    pub(super) fn attached(&mut self, now: u64) {
        if !core::mem::replace(&mut self.reads.attached, true)
            && let Some(due) = self.reads.due.as_mut()
        {
            due.since_ns = now;
        }
    }

    /// The line for the log, if a read of every key has ended.
    pub(super) fn say_read(&mut self, host: &Host) {
        if let Some(line) = self.reads.say.take() {
            host.log(LOG_INFO, &line);
        }
    }

    /// Every watched key is to be read again, those left out that are
    /// trusted when their turn comes. `short`: for a bank of which not every
    /// write is known, so that L waits for it. A read that is open is ended
    /// first.
    pub(super) fn read_every_key(&mut self, why: &'static str, short: bool) {
        let reads = &mut self.reads;
        let due = reads.due.get_or_insert(Due {
            why,
            since_ns: self.now,
            short,
        });
        due.short |= short;
        reads.at_root = true;
        reads.owed |= short;
    }

    /// The same, and whatever was read does not count any more.
    pub(super) fn read_all_anew(&mut self, why: &'static str) {
        self.take_back(0);
        self.reads.finished.clear();
        self.reads.from_slot = 0;
        self.end_open(why);
    }

    /// The read that is open cannot go on. Another one is made.
    fn end_open(&mut self, why: &'static str) {
        let reads = &mut self.reads;
        if core::mem::take(&mut reads.open)
            && let Some(recovery) = reads.recovery.take()
        {
            // The keys are waited for since then.
            let due = reads.due.get_or_insert(Due {
                why: recovery.why,
                since_ns: recovery.since_ns,
                short: false,
            });
            due.since_ns = due.since_ns.min(recovery.since_ns);
        }
        self.read_every_key(why, true);
    }

    /// Writes of banks from `slot` on are missing, which was not known until
    /// now: what was concluded about such banks since the last "caught up"
    /// record is taken back. The open read goes back to the key it was at
    /// then. If it has not come any further for [`GO_BACK_NS`], it goes on
    /// instead, for the sake of the tip, but makes nothing good.
    pub(super) fn take_back(&mut self, slot: u64) {
        let reads = &mut self.reads;
        let sure_ns = reads.sure_ns;
        reads
            .finished
            .retain(|finished| finished.at_ns < sure_ns || finished.top.0 < slot);
        if reads.through >= Some(slot) {
            reads.through = reads.sure_through;
        }
        if !reads.open || reads.bank.is_none_or(|(top, _)| top < slot) {
            return;
        }
        // The keys passed over for a request count with its answer.
        let asked = self.accounts_query.is_some_and(
            |query| matches!(query.what, For::Pass { pass, .. } if pass == reads.pass),
        );
        if !asked && reads.sure_cursor == Some(reads.cursor) {
            return;
        }
        match reads.sure_cursor {
            Some(cursor) if self.now.saturating_sub(reads.sure_at_ns) < GO_BACK_NS => {
                reads.cursor = cursor;
                // The answer that is on its way does not move it on.
                reads.pass = reads.pass.wrapping_add(1);
            }
            _ => reads.void = true,
        }
    }

    /// For the messages of the file model.
    #[cfg(all(test, feature = "test-args"))]
    pub(crate) fn l_state(&self) -> String {
        let reads = &self.reads;
        format!(
            "limit {:?} short {:?} through {:?}/{:?} finished {:?} open {} cursor {} target {} \
             bank {:?} void {} due {:?} unsealed {:?}",
            reads.limit(),
            reads.short,
            reads.through,
            reads.sure_through,
            reads.finished,
            reads.open,
            reads.cursor,
            reads.target,
            reads.bank,
            reads.void,
            reads.due,
            reads.unsealed,
        )
    }

    /// The highest slot L may move to, by the short banks.
    pub(super) fn l_limit(&self) -> Option<u64> {
        self.reads.limit()
    }

    /// Whether a bank at or below the root is short and not made good.
    pub fn short_at_root(&self) -> bool {
        self.tree
            .root_slot()
            .is_none_or(|root| self.reads.limit() < Some(root))
    }

    /// The reads that have ended: those whose banks are rooted make their
    /// short banks good, those whose banks are gone count for nothing.
    pub(super) fn poll_finished(&mut self) {
        if !core::mem::take(&mut self.reads.finished_due) {
            return;
        }
        let (tree, reads) = (&self.tree, &mut self.reads);
        let last = reads.finished.back().map(|finished| finished.at_ns);
        let (mut through, mut through_ns) = (reads.through, reads.through_ns);
        let mut sure = None;
        let mut dropped = None;
        reads.finished.retain(|finished| {
            let (slot, id) = finished.top;
            match tree.state_at(id, slot) {
                BankState::Root | BankState::Compacted => {
                    if Some(finished.target) > through {
                        through = Some(finished.target);
                        through_ns = finished.at_ns;
                    }
                    if finished.at_ns < reads.sure_ns {
                        sure = sure.max(Some(finished.target));
                    }
                    false
                }
                BankState::Removed | BankState::Stale => {
                    dropped = Some(finished.at_ns);
                    false
                }
                _ => true,
            }
        });
        if through != reads.through {
            reads.through = through;
            reads.through_ns = through_ns;
            if let Some(pools) = self.pools.as_mut() {
                pools.note_progress();
            }
        }
        reads.sure_up_to(sure);
        // A later read that stands has looked at every key as well.
        if dropped.is_some() && dropped == last && !reads.is_open() {
            self.read_every_key("another fork was rooted", true);
        }
    }

    /// `key` is to be read from a frozen bank at or after `bank` (slot and
    /// id), unless it is known there. If that bank was dropped, at or
    /// after the root.
    pub(super) fn name_key(&mut self, key: Pubkey, mut bank: (u64, u64)) {
        let mut state = self.tree.state_at(bank.1, bank.0);
        if state == BankState::Removed {
            let (Some(slot), Some(root)) = (self.tree.root_slot(), self.tree.root()) else {
                return;
            };
            bank = (slot, root);
            state = BankState::Root;
        }
        let reads = &mut self.reads;
        if reads.named_len >= MAX_NAMED {
            let slots = reads.named.values().map(|(slot, _)| *slot);
            reads.from_slot = slots.chain([bank.0]).fold(reads.from_slot, u64::max);
            reads.named.clear();
            reads.named_len = 0;
            self.read_every_key("too many keys to read", false);
            return;
        }
        let (_, keys) = reads
            .named
            .entry(bank.1)
            .or_insert_with(|| (bank.0, BTreeSet::new()));
        if keys.insert(key) {
            reads.named_len = reads.named_len.saturating_add(1);
        }
        // A live bank becomes readable with its `frozen` event.
        reads.ready |= !matches!(state, BankState::Live | BankState::Unknown);
    }

    /// A named key was answered, or is known, in the frozen `bank`.
    fn answered(&mut self, key: Pubkey, bank: (u64, u64)) {
        if self.is_rooted(bank.0, bank.1) {
            return;
        }
        let reads = &mut self.reads;
        let (_, keys) = reads
            .answered
            .entry(bank.1)
            .or_insert_with(|| (bank.0, Vec::new()));
        if reads.answered_len >= MAX_NAMED {
            reads.answered_full = true;
            return;
        }
        reads.answered_len = reads.answered_len.saturating_add(1);
        keys.push(key);
    }

    /// Gives up the outstanding request. Named keys go back.
    pub(super) fn drop_accounts_query(&mut self) {
        let Some(query) = self.accounts_query.take() else {
            return;
        };
        let keys = core::mem::take(&mut self.reads.asked);
        let banks = core::mem::take(&mut self.reads.asked_for);
        if query.what == For::Named {
            for (key, bank) in keys.into_iter().zip(banks) {
                self.name_key(key, bank);
            }
            self.reads.ready = true;
        }
    }

    /// Takes in what the tree says now, if it changed.
    fn refresh_banks(&mut self) {
        if !core::mem::take(&mut self.reads.stale) {
            return;
        }
        let root = self.tree.root();
        let mut frozen = core::mem::take(&mut self.reads.frozen);
        frozen.clear();
        frozen.extend(
            self.tree
                .banks()
                .filter(|(id, bank)| Some(*id) == root || (bank.frozen && bank.ancestry_known))
                .map(|(id, bank)| (bank.slot, id)),
        );
        frozen.sort_unstable_by(|a, b| b.cmp(a));
        let (tree, reads) = (&self.tree, &mut self.reads);
        reads.frozen = frozen;
        let mut dropped = Vec::new();
        reads.named.retain(|id, (slot, keys)| {
            let kept = tree.state_at(*id, *slot) != BankState::Removed;
            if !kept {
                dropped.extend(keys.iter().map(|key| (*key, (*slot, *id))));
            }
            kept
        });
        reads.named_len = reads.named.values().map(|(_, keys)| keys.len()).sum();
        reads.ready = reads.named_len > 0;
        let mut bank_dropped = !dropped.is_empty();
        reads.answered.retain(|id, (slot, keys)| {
            let state = tree.state_at(*id, *slot);
            if state == BankState::Removed {
                bank_dropped = true;
                dropped.extend(keys.iter().map(|key| (*key, (*slot, *id))));
            }
            // Below the root every bank has the answer.
            matches!(state, BankState::Frozen | BankState::Live)
        });
        reads.answered_len = reads.answered.values().map(|(_, keys)| keys.len()).sum();
        if bank_dropped && core::mem::take(&mut reads.answered_full) {
            self.read_every_key("a bank that was read was dropped", false);
        } else {
            for (key, bank) in dropped {
                self.name_key(key, bank);
            }
        }
        let (tree, reads) = (&self.tree, &self.reads);
        // The chain that the open read was on is gone: the root took another
        // fork.
        if reads.open
            && reads
                .bank
                .is_some_and(|(slot, id)| tree.state_at(id, slot) == BankState::Removed)
        {
            self.end_open("another fork was rooted");
        }
    }

    /// Schedules a key stored from a fill result to be read by key at or above
    /// `tip_slot`, and marks root confirmation owed until a root at or above
    /// `tip_slot` knows every watched key.
    pub(super) fn note_fill_key(&mut self, key: Pubkey, tip_slot: u64) {
        self.reads.from_slot = self.reads.from_slot.max(tip_slot);
        self.reads.at_root = true;
        self.reads.owed = true;
        self.reads.rooted = 0;
        self.reads.unknown = false;
        let bank = self
            .tree
            .banks()
            .map(|(id, bank)| (bank.slot, id))
            .max()
            .or_else(|| self.tree.root_slot().zip(self.tree.root()));
        match bank {
            Some(bank) => self.name_key(key, bank),
            None => self.read_every_key("a fill", false),
        }
    }

    /// Reads the `SLOT_HASHES` sysvar at the root when the fill intake needs
    /// bank hashes to verify an archive's ledger.
    fn read_slot_hashes(&mut self, host: &Host, stats: &Stats, now: u64) -> bool {
        let (Some(root_slot), Some(root)) = (self.tree.root_slot(), self.tree.root()) else {
            return false;
        };
        let wants = self
            .pools
            .as_ref()
            .is_some_and(|pools| pools.wants_slot_hashes(root_slot));
        let bank = (root_slot, root);
        if !wants || !self.may_ask(bank, now) {
            return false;
        }
        self.send_accounts(
            host,
            stats,
            now,
            bank,
            vec![mev_pool_cache::fill::SLOT_HASHES],
            For::SlotHashes,
        )
    }

    /// Reads by key: keeps the two kinds of it going, in turn.
    pub(super) fn poll_accounts(&mut self, host: &Host, stats: &Stats, now: u64) {
        // The start also knows banks that only a reply of it named.
        let uncovered = self
            .pools
            .as_ref()
            .map_or(0, |pools| pools.start().highest_uncovered_slot());
        if uncovered > self.short_slot {
            self.note_short(0, uncovered);
        }
        if self.queries_off
            || self.accounts_query.is_some()
            || self.needs_banks
            || self.banks_query.is_some()
            || !self.tree.is_trusted()
            || !self.versions.is_active()
        {
            return;
        }
        self.refresh_banks();
        self.open_read(stats);
        if self.read_slot_hashes(host, stats, now) {
            return;
        }
        let named_first = self.reads.named_first;
        let sent = named_first && self.read_named(host, stats, now);
        if !sent && !self.read_pass(host, stats, now) && !named_first {
            self.read_named(host, stats, now);
        }
    }

    /// Begins the next read of every key when none is open. Not before this
    /// callback could ask for one: only now all the banks from before an
    /// activation are known.
    fn open_read(&mut self, stats: &Stats) {
        // A short bank that is above the target of the last read.
        if self.short_slot > self.reads.target {
            self.read_every_key("a bank without all of its writes", true);
        }
        let reads = &mut self.reads;
        if reads.open {
            return;
        }
        let Some(due) = reads.due.take() else {
            return;
        };
        reads.open = true;
        reads.pass = reads.pass.wrapping_add(1);
        reads.target = self.short_slot;
        reads.bank = None;
        reads.void = false;
        reads.sure_cursor = None;
        reads.moved_to(0, self.now);
        reads.rooted = 0;
        reads.unknown = false;
        reads.recovery = Some(Recovery {
            why: due.why,
            since_ns: due.since_ns,
            first_ns: None,
            read: 0,
        });
        stats.reads_every_key.inc();
        if due.short {
            stats.reads_short.inc();
        }
    }

    /// After `BANK_PASSED` or `BANK_NOT_FOUND` another bank is asked at
    /// once, and once only; the same one again, like any other failure,
    /// after the backoff.
    fn may_ask(&self, bank: (u64, u64), now: u64) -> bool {
        self.passed_bank.is_some_and(|passed| passed != bank) || self.accounts_backoff.ready(now)
    }

    /// The frozen bank for the read of every key: the newest at or above
    /// its target, on the chain of the bank it read last.
    fn pass_bank(&self) -> Option<(u64, u64)> {
        let last = self
            .reads
            .bank
            .filter(|(slot, id)| !self.is_rooted(*slot, *id));
        let lowest = self.reads.target.max(self.reads.from_slot);
        self.reads
            .frozen
            .iter()
            .take_while(|(slot, _)| *slot >= lowest)
            .find(|(_, id)| last.is_none_or(|(_, last)| self.tree.is_ancestor(last, *id)))
            .copied()
    }

    /// Whether every bank above the root descends from this one.
    fn is_rooted(&self, slot: u64, id: u64) -> bool {
        matches!(
            self.tree.state_at(id, slot),
            BankState::Root | BankState::Compacted | BankState::Stale
        )
    }

    /// The next keys of the read of every key. Returns whether a request
    /// went out.
    fn read_pass(&mut self, host: &Host, stats: &Stats, now: u64) -> bool {
        if !self.reads.open {
            return false;
        }
        let Some(bank) = self.pass_bank().filter(|bank| self.may_ask(*bank, now)) else {
            return false;
        };
        let start = self.reads.cursor;
        let mut end = start;
        let mut keys = Vec::new();
        let mut trusted = false;
        for key in self.watched.iter().skip(start).take(MAX_LOOKED) {
            if keys.len() >= usize::from(MAX_QUERY_KEYS) {
                break;
            }
            end = end.saturating_add(1);
            if self.versions.resolve(&self.tree, key, bank.1).trusted {
                trusted = true;
            } else {
                keys.push(*key);
            }
        }
        if trusted {
            self.first_trusted(now);
        }
        // What was passed over counts as read here.
        self.reads.bank = Some(bank);
        if keys.is_empty() {
            self.reads.moved_to(end, now);
            if end >= self.watched.len() {
                self.pass_read(stats, now);
            }
            return false;
        }
        let what = For::Pass {
            pass: self.reads.pass,
            end,
        };
        self.reads.named_first = true;
        self.send_accounts(host, stats, now, bank, keys, what)
    }

    /// Every key was read once, or was trusted already.
    fn pass_read(&mut self, stats: &Stats, now: u64) {
        let reads = &mut self.reads;
        reads.open = false;
        if let Some(top) = reads.bank
            && !reads.void
        {
            if reads.finished.len() >= MAX_FINISHED {
                reads.finished.pop_back();
            }
            reads.finished.push_back(Finished {
                target: reads.target,
                top,
                at_ns: now,
            });
            reads.finished_due = true;
        }
        let slot = reads.bank.map_or(0, |(slot, _)| slot);
        let Some(recovery) = reads.recovery.take() else {
            return;
        };
        let ms = |at: u64| Duration::from_nanos(at.saturating_sub(recovery.since_ns)).as_millis();
        let first = recovery
            .first_ns
            .map_or_else(|| "-".to_owned(), |at| ms(at).to_string());
        stats.tip_ms.set(u64::try_from(ms(now)).unwrap_or(u64::MAX));
        if reads
            .said_ns
            .is_some_and(|said| now.saturating_sub(said) < COUNT_PERIOD_NS)
        {
            // Short banks can come one after the other.
            return;
        }
        reads.said_ns = Some(now);
        reads.say = Some(format!(
            "placeholder: keys read at the tip after {}: first_trusted_ms={first} all_ms={} \
             keys={} read={} slot={slot}",
            recovery.why,
            ms(now),
            self.watched.len(),
            recovery.read,
        ));
    }

    /// Some key is trusted at the tip.
    fn first_trusted(&mut self, now: u64) {
        if let Some(recovery) = self.reads.recovery.as_mut() {
            recovery.first_ns.get_or_insert(now);
        }
    }

    /// Named keys that a frozen bank can answer, the newest such bank
    /// first. Returns whether a request went out.
    fn read_named(&mut self, host: &Host, stats: &Stats, now: u64) -> bool {
        if !self.reads.ready {
            return false;
        }
        let mut looked = 0usize;
        for n in 0..self.reads.frozen.len() {
            let Some(bank) = self.reads.frozen.get(n).copied() else {
                break;
            };
            if !self.may_ask(bank, now) {
                return false;
            }
            let before: Vec<(u64, u64)> = self
                .reads
                .named
                .iter()
                .map(|(id, (slot, _))| (*slot, *id))
                .filter(|(slot, id)| {
                    self.is_rooted(*slot, *id) || self.tree.is_ancestor(*id, bank.1)
                })
                .collect();
            let mut keys = Vec::new();
            let mut banks = Vec::new();
            let mut known = Vec::new();
            for (slot, id) in before {
                let Some((_, named)) = self.reads.named.get_mut(&id) else {
                    continue;
                };
                while keys.len() < usize::from(MAX_QUERY_KEYS)
                    && looked < MAX_LOOKED
                    && let Some(key) = named.pop_first()
                {
                    looked = looked.saturating_add(1);
                    self.reads.named_len = self.reads.named_len.saturating_sub(1);
                    // More than one bank may have named it. The last one is
                    // asked for: the banks come in the order of the chain.
                    if let Some(at) = keys.iter().position(|asked| *asked == key) {
                        if let Some(named) = banks.get_mut(at) {
                            *named = (slot, id);
                        }
                    } else if self.versions.known_at(&self.tree, &key, bank.1).trusted {
                        // Written again in full since, or read.
                        known.push(key);
                    } else {
                        keys.push(key);
                        banks.push((slot, id));
                    }
                }
                if named.is_empty() {
                    self.reads.named.remove(&id);
                }
            }
            for key in known {
                self.answered(key, bank);
            }
            if !keys.is_empty() {
                self.reads.named_first = false;
                self.reads.asked_for = banks;
                return self.send_accounts(host, stats, now, bank, keys, For::Named);
            }
            if looked >= MAX_LOOKED {
                // The next callback goes on.
                return false;
            }
        }
        self.reads.ready = false;
        false
    }

    /// Asks for `keys` as of `bank`. Returns whether the request is out.
    pub(super) fn send_accounts(
        &mut self,
        host: &Host,
        stats: &Stats,
        now: u64,
        bank: (u64, u64),
        keys: Vec<Pubkey>,
        what: For,
    ) -> bool {
        // The query of this request: if it does not go out, its keys go
        // back like those of one that failed.
        let query = Outstanding {
            id: 0,
            at_ns: now,
            keys: keys.len(),
            bank,
            what,
        };
        self.passed_bank = None;
        self.reads.asked = keys;
        self.accounts_query = Some(query);
        let Some(id) = self.next_query_id(host, stats) else {
            self.drop_accounts_query();
            return false;
        };
        let keys = &self.reads.asked;
        if self.versions.begin_query(id, Some(bank), keys).is_err() {
            self.accounts_backoff.fail(now);
            self.drop_accounts_query();
            return false;
        }
        match host.get_accounts(id, Some(bank), keys) {
            Ok(()) => {
                stats.accounts_queries.inc();
                self.accounts_query = Some(Outstanding { id, ..query });
                true
            }
            Err(error) => {
                self.versions.abort_query(id);
                self.drop_accounts_query();
                stats.queries_refused.inc();
                if error == HostError::Closed {
                    self.queries_closed(host, stats, "GetAccounts");
                } else {
                    self.accounts_backoff.fail(now);
                    warn_once(host, &self.accounts_backoff, "GetAccounts", error);
                }
                false
            }
        }
    }

    /// A complete reply to `query`.
    pub(super) fn accounts_read(&mut self, stats: &Stats, query: Outstanding, now: u64) {
        let keys = core::mem::take(&mut self.reads.asked);
        self.reads.asked_for.clear();
        if query.what == For::SlotHashes {
            let kept = self
                .versions
                .known_at(&self.tree, &mev_pool_cache::fill::SLOT_HASHES, query.bank.1)
                .version
                .and_then(|version| match &version.state {
                    AccountState::Present {
                        data: Some(data), ..
                    } => Some(data.as_ref()),
                    _ => None,
                })
                .is_some_and(|data| {
                    self.pools
                        .as_mut()
                        .is_some_and(|pools| pools.on_slot_hashes(query.bank.0, data))
                });
            if !kept {
                self.accounts_backoff.fail(now);
            }
            return;
        }
        self.pools_read(&keys, query.bank);
        if query.what == For::Doubt {
            return;
        }
        let mut trusted = false;
        for key in &keys {
            let Resolved {
                version,
                trusted: known,
            } = self.versions.known_at(&self.tree, key, query.bank.1);
            trusted |= known && version.is_some_and(|version| self.has_data(&version.state));
            if known {
                self.reads.read_in_vain.remove(key);
            } else {
                self.reads.read_in_vain.insert(*key);
            }
        }
        if trusted {
            self.first_trusted(now);
        }
        if query.what == For::Named {
            for key in &keys {
                self.answered(*key, query.bank);
            }
        }
        self.reads.held_due = true;
        if let For::Pass { pass, end } = query.what {
            if let Some(recovery) = self.reads.recovery.as_mut() {
                recovery.read = recovery.read.saturating_add(count(keys.len()));
            }
            if pass == self.reads.pass {
                self.reads.moved_to(end, now);
                if end >= self.watched.len() {
                    self.pass_read(stats, now);
                }
            }
        }
    }

    /// An account that a module could use: of an owner program, with data.
    fn has_data(&self, state: &AccountState) -> bool {
        matches!(
            state,
            AccountState::Present { owner, data: Some(_), .. } if self.owner_set.contains(owner)
        )
    }

    /// Whether every key is known at the root: goes through them once no
    /// short bank is left and no read is open.
    pub(super) fn poll_root(&mut self) {
        let reads = &self.reads;
        if !reads.at_root || !self.is_idle() || !reads.finished.is_empty() {
            return;
        }
        let (Some(root_slot), Some(root)) = (self.tree.root_slot(), self.tree.root()) else {
            return;
        };
        if root_slot < self.short_slot.max(reads.from_slot) {
            return;
        }
        for _ in 0..MAX_LOOKED {
            let Some(key) = self.watched.get(self.reads.rooted) else {
                if self.reads.unknown {
                    self.read_every_key("a key that the root does not have", false);
                } else {
                    self.reads.at_root = false;
                    self.reads.owed = false;
                }
                return;
            };
            self.reads.rooted = self.reads.rooted.saturating_add(1);
            if !self.versions.known_at(&self.tree, key, root).trusted {
                self.reads.unknown |= !self.reads.read_in_vain.contains(key);
            }
        }
    }

    /// Decides about the keys held at the root. One that is not known there
    /// is read; the answer counts when the root has reached its bank.
    pub(super) fn poll_held(&mut self) {
        let (Some(root_slot), Some(root)) = (self.tree.root_slot(), self.tree.root()) else {
            return;
        };
        let Some(pools) = self.pools.as_mut() else {
            return;
        };
        let reads = &mut self.reads;
        if core::mem::take(&mut reads.held_due) {
            reads.held_left = pools.start().held();
        }
        let view = View {
            tree: &self.tree,
            versions: &self.versions,
            owners: &self.owner_set,
        };
        let mut unknown = Vec::new();
        for _ in 0..reads.held_left.min(MAX_LOOKED) {
            reads.held_left = reads.held_left.saturating_sub(1);
            let Some((key, slot)) = pools.start().held_after(&reads.held_at) else {
                reads.held_left = 0;
                break;
            };
            reads.held_at = key;
            if slot <= root_slot
                && !pools.decide_held(view, &key, reads.read_in_vain.contains(&key))
            {
                unknown.push(key);
            }
        }
        for key in unknown {
            self.name_key(key, (root_slot, root));
        }
    }

    /// Counts the keys that are trusted at the newest frozen bank, a few in
    /// each callback and once a second at most.
    pub(super) fn poll_count(&mut self, stats: &Stats, now: u64) {
        let (tree, reads) = (&self.tree, &mut self.reads);
        if reads
            .count_bank
            .is_some_and(|(_, id)| !matches!(tree.state(id), BankState::Frozen | BankState::Root))
        {
            reads.count_bank = None;
        }
        let Some((slot, bank)) = reads.count_bank.or_else(|| {
            let due = now >= reads.count_from_ns;
            reads.frozen.first().copied().filter(|_| due)
        }) else {
            return;
        };
        if reads.count_bank.is_none() {
            reads.count_bank = Some((slot, bank));
            reads.count_at = 0;
            reads.count = 0;
            reads.count_from_ns = now.saturating_add(COUNT_PERIOD_NS);
        }
        for _ in 0..COUNTED {
            let Some(key) = self.watched.get(reads.count_at) else {
                stats.tip_trusted.set(reads.count);
                stats.tip_slot.set(slot);
                reads.count_bank = None;
                return;
            };
            reads.count_at = reads.count_at.saturating_add(1);
            let trusted = self.versions.resolve(tree, key, bank).trusted;
            reads.count = reads.count.saturating_add(u64::from(trusted));
        }
    }
}
