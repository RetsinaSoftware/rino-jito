//! The pool set of the placeholder and its cache file (pool cache design,
//! parts A, C and D).
//!
//! The placeholder has no pools of its own. Its pool set is every account
//! that one of its owner programs (`owners`) owns: the stand-in for "the
//! pool accounts of a module". With the module argument `cache` the set is
//! kept in a cache file ([`mev_pool_cache::file`]) and the start sequence
//! of a module with a cache runs ([`mev_pool_cache::start`]); without it
//! nothing here exists and the module behaves as before.
//!
//! What this type does, and [`crate::mirror`] calls it for:
//!
//! - **Start.** The file is opened and scanned in a thread of its own
//!   that `mev_create` starts, so that neither `mev_create` nor a callback
//!   pays for what the file holds; the module subscribes when that is
//!   done. Whatever is wrong with the file is logged
//!   and the module runs on, with or without a cache. The keys of its
//!   entries join the accounts the mirror reads by key after every
//!   barrier, so every known key is read by key after the gap: the list of
//!   changed accounts names no closed account, the read finds them.
//! - **Found.** An account of an owner program that a record brings with
//!   all of its data is stored when its key is new to the file or its
//!   owner or length changed, not on every write: one copy of the record's
//!   own bytes. One that comes without all of its data, or that a
//!   `GetChangedAccounts` reply names, is *held* until a read by key in a
//!   frozen bank at or after the one that named it has stored it.
//! - **Gone.** Records of two rings can come in another order than they
//!   were committed, and a bank above the root can make an account again
//!   that a read at the root finds missing. So neither a record nor a read
//!   removes an entry. An account that one of them shows as closed, missing
//!   or of another owner is put *in doubt*, and from the first later root
//!   on that is not below the bank that said so, its state at the root
//!   decides: there and trusted, the entry stays and the doubt
//!   ends; gone and trusted, with no bank above the root that holds it, the
//!   entry leaves the file; not trusted, it is read by key at that root,
//!   and the reply decides. A bank above the root that says otherwise
//!   keeps the doubt open, and so does an entry stored at a slot above the
//!   root. At most [`MAX_DOUBT`] accounts are in doubt; one more keeps its
//!   entry and is counted, and the read by key of the next start finds it.
//!   A new entry that a record or a list of changed accounts brought is in
//!   doubt from the start: its close may have come before it, and the bank
//!   that made it may be dropped. L waits for no doubt.
//! - **L.** After a root, a "caught up" record, a whole reply or a
//!   released key, L moves as far as [`Start::advance`] allows and is
//!   written to the file at once. It does not pass a short bank before a
//!   read of every key that began with that bank as its target, or a later
//!   one, is done and rooted.
//! - **Report.** The state of the file and of the gap is logged when it
//!   changes and is in the report line `placeholder: pools`. A gap that is
//!   incomplete is logged as `pool set incomplete`; the module runs on.
//!
//! - **Fill (part D).** With `cache_fill_dir`, a file opened under a stated
//!   shred version starts a [`mev_pool_cache::intake::Intake`] thread. If the
//!   file is already complete (`L` set and the missing mark clear), `complete()`
//!   is called at once to clean up any `fill.request` and `fill.result` left by
//!   an earlier run. While the gap is incomplete (for any reason other than
//!   [`Incomplete::NotKept`]), the module reads the `SLOT_HASHES` sysvar at the
//!   root when asked, updates `intake.need(S, has_through)` whenever the
//!   provisional slot begins (with `has_through` set to `L` only when the
//!   missing mark is clear), stores fill entries under the rule that the higher
//!   slot wins and the file wins on equal slot, and calls
//!   [`Start::fill_complete`] after each `CAUGHT_UP` once `intake.stored()` is
//!   present. On [`Fill::Done`] it stores `L`, clears the missing mark, and
//!   calls `intake.complete()` in that order. On [`Incomplete::NotKept`] it
//!   withdraws the request without moving `L` or clearing the mark.
//! - A test build (cargo feature `test-args`, off by default) also has
//!   `cache_assume_empty=1`, with which a test states that the owner programs
//!   had no account when the module first settled on a file that this start
//!   made.
//!
//! The file belongs to one ledger: it is opened with the shred version the
//! validator stated ([`mev_api::Host::shred_version`]). A file made under
//! another one starts empty. Without a stated one (a validator before
//! control protocol 1.3) the L of a kept file is dropped, so that start
//! stays incomplete.

use {
    crate::{
        Pubkey,
        config::{CacheSettings, hex_key},
        stats::{LOG_INFO, LOG_WARN, Stats},
    },
    mev_api::{
        account_versions::{Absent, AccountState, AccountVersions, Version},
        bank_tree::BankTree,
        wire::{AccountWriteView, MAX_QUERY_KEYS},
    },
    mev_pool_cache::{
        file::{self, Cache, Ledger, Options, Put, Report, State, Unavailable},
        fill::{Filter, Term},
        intake::{Intake, Step},
        start::{Fill, Gap, Incomplete, Start},
    },
    std::{
        collections::{BTreeMap, HashSet},
        fmt::Write,
        ops::Bound,
        path::PathBuf,
        time::Duration,
    },
};

/// Accounts in doubt at a time.
pub const MAX_DOUBT: usize = 4096;

/// Accounts in doubt that one callback looks at.
const DOUBTS_PER_CALL: usize = 256;

/// How often the fill intake thread checks the fill directory.
#[cfg(test)]
const FILL_PERIOD: Duration = Duration::from_millis(10);
#[cfg(not(test))]
const FILL_PERIOD: Duration = Duration::from_millis(250);

/// What the mirror knows, for a decision about an account in doubt.
#[derive(Clone, Copy)]
pub struct View<'a> {
    pub tree: &'a BankTree,
    pub versions: &'a AccountVersions,
    pub owners: &'a HashSet<Pubkey>,
}

impl View<'_> {
    /// Whether `version` says that an owner program has the account.
    fn alive(&self, version: &Version) -> bool {
        matches!(
            &version.state,
            AccountState::Present { owner, .. } if self.owners.contains(owner)
        )
    }

    /// Whether a bank above the root says of `key` that it is alive, or
    /// with `false` that it is not.
    fn says_above(&self, key: &Pubkey, alive: bool) -> bool {
        self.versions
            .versions_above(self.tree, key)
            .any(|version| self.alive(version) == alive)
    }
}

/// What [`Pools::put`] did with an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PutOutcome {
    /// Stored a key that the file did not hold.
    Added,
    /// Replaced an existing entry in the file.
    Updated,
    /// No cache is open, or the file refused the store (full or too large).
    Refused,
}

/// What is known at the root of an account in doubt.
enum Verdict {
    /// The doubt is over. The entry left the file if the account is gone.
    Over,
    /// A bank or an entry above the root is in the way.
    Later,
    /// Not trusted at the root: to be read by key.
    Unsure,
}

/// The pool set's cache and the start sequence. See the
/// [module docs](self).
pub struct Pools {
    cache: Option<Cache>,
    report: Report,
    start: Start,
    /// TEST ONLY (`cache_assume_empty`): set when this start made the
    /// file; cleared once used.
    #[cfg(feature = "test-args")]
    test_only_assume_empty: bool,
    /// Accounts of the file that may be gone, each with the lowest root
    /// slot at which that is decided: above the root at which the doubt
    /// came up, and not below the bank that gave rise to it.
    doubt: BTreeMap<Pubkey, u64>,
    /// The root at which the doubts are gone through, how many are still
    /// to be looked at there, and the one looked at last.
    doubt_root: Option<u64>,
    doubt_left: usize,
    doubt_at: Pubkey,
    /// Those that are not trusted at that root and not asked for yet.
    unsure: Vec<Pubkey>,
    /// Accounts that were not put in doubt for want of room.
    doubt_full: u64,
    /// Something happened that may let L move.
    try_advance: bool,
    /// When L moved last, or when the module first saw its file.
    l_since_ns: Option<u64>,
    /// P and S as they were last seen, and when P moved or began last.
    provisional: Option<(u64, u64)>,
    p_since_ns: u64,
    /// The gap state that was logged last.
    logged: Option<Gap>,
    /// Stores the file refused (new keys or updates of existing keys).
    refused_new: u64,
    /// Holds given up because the key cannot be read (the watch list was
    /// full).
    unread: u64,
    /// Directory for `fill.request` and `fill.result`, if configured.
    fill_dir: Option<PathBuf>,
    /// Filter sent in fill requests (every account owned by `owners`).
    fill_filter: Filter,
    /// The validator's stated shred version, if non-zero.
    shred_version: Option<u32>,
    /// The module's side of a fill, while active or after cleanup.
    intake: Option<Intake>,
    /// Last `(least_slot, has_through)` handed to `intake.need`.
    fill_need: Option<(u64, Option<u64>)>,
    /// Whether withdrawal after `NotKept` was already logged.
    fill_withdrawn: bool,
    /// Whether `Intake::start` failure was already logged.
    fill_start_failed: bool,
    /// Whether `CAUGHT_UP`, `Step::Stored`, or a move of `P` may let a
    /// stored fill complete.
    try_fill_complete: bool,
}

impl Pools {
    /// Opens the cache file for the ledger of `shred_version` (what the
    /// validator of this session stated; `None`: it stated none). Never
    /// fails: without a usable file there is no cache, and the report
    /// says why.
    pub fn open(settings: &CacheSettings, owners: &[Pubkey], shred_version: Option<u32>) -> Self {
        let stated_shred = shred_version.filter(|version| *version != 0);
        let options = Options {
            label: settings.label.clone(),
            start_empty: settings.empty,
            ledger: Ledger::stated(stated_shred.unwrap_or(0)),
            ..Options::new(&settings.path, settings.entries, settings.bytes)
        };
        let opened = file::open(&options);
        #[cfg_attr(not(feature = "test-args"), expect(unused_mut))]
        let mut cache = opened.cache;
        #[cfg(feature = "test-args")]
        if let (Some(cache), Some(points)) = (cache.as_mut(), settings.test_only_kill_after) {
            cache.end_process_after(points);
        }
        let start = match &cache {
            Some(cache) => Start::new(cache.last_complete_slot(), cache.entries_missing()),
            None => Start::new(None, false),
        };
        #[cfg(feature = "test-args")]
        let test_only_assume_empty =
            settings.test_only_assume_empty && opened.report.state == State::Created;
        let fill_dir = settings.fill_dir.as_ref().map(PathBuf::from);
        let fill_filter = Filter {
            terms: owners.iter().copied().map(Term::owner).collect(),
        };
        let mut intake = None;
        if let (Some(cache_ref), Some(dir), Some(sv)) = (&cache, &fill_dir, stated_shred)
            && cache_ref.ledger_stated()
        {
            if cache_ref.last_complete_slot().is_some() && !cache_ref.entries_missing() {
                // File is complete: remove any request/result left by a prior run.
                if let Ok(mut cleaner) = Intake::start(dir, fill_filter.clone(), sv, FILL_PERIOD) {
                    cleaner.complete();
                    intake = Some(cleaner);
                }
            } else {
                #[cfg(feature = "test-args")]
                let skip_for_assume = test_only_assume_empty
                    && cache_ref.last_complete_slot().is_none()
                    && !cache_ref.entries_missing();
                #[cfg(not(feature = "test-args"))]
                let skip_for_assume = false;
                if !skip_for_assume
                    && let Ok(started) = Intake::start(dir, fill_filter.clone(), sv, FILL_PERIOD)
                {
                    intake = Some(started);
                }
            }
        }
        Self {
            cache,
            report: opened.report,
            start,
            // Only for a file this start made: one that existed keeps
            // its gap, whatever it holds.
            #[cfg(feature = "test-args")]
            test_only_assume_empty,
            doubt: BTreeMap::new(),
            doubt_root: None,
            doubt_left: 0,
            doubt_at: [0; 32],
            unsure: Vec::new(),
            doubt_full: 0,
            try_advance: false,
            l_since_ns: None,
            provisional: None,
            p_since_ns: 0,
            logged: None,
            refused_new: 0,
            unread: 0,
            fill_dir,
            fill_filter,
            shred_version: stated_shred,
            intake,
            fill_need: None,
            fill_withdrawn: false,
            fill_start_failed: false,
            try_fill_complete: false,
        }
    }

    /// What the open found, for the log.
    pub fn describe(&self) -> String {
        let report = &self.report;
        let mut line = String::from("placeholder: cache ");
        let _ = match report.state {
            State::Created => write!(line, "created"),
            State::Kept => write!(line, "kept"),
            State::Emptied(why) => write!(line, "started empty ({why:?})"),
            State::Unavailable(Unavailable::Locked) => {
                write!(
                    line,
                    "not available: another instance holds it; running without"
                )
            }
            State::Unavailable(why) => write!(line, "not available ({why:?}); running without"),
        };
        let _ = write!(
            line,
            " entries={} dropped_damaged={} retired_older={} entries_missing={} l={} was_clean={} \
             interrupted={} previous_writer={} tmpfs={} shred_version={} dropped_l={}",
            report.entries,
            report.dropped_damaged,
            report.retired_older,
            u8::from(report.entries_missing),
            slot_text(report.last_complete_slot),
            report
                .was_clean
                .map_or("-", |clean| if clean { "1" } else { "0" }),
            report
                .interrupted
                .map_or_else(|| "-".to_owned(), |step| format!("{step:?}")),
            report.previous_writer.0,
            u8::from(report.on_tmpfs),
            // Of the file; 0: made without one. `dropped_l`: the L of a
            // kept file that was not believed, for want of a shred version.
            report.shred_version,
            slot_text(report.dropped_last_slot),
        );
        line
    }

    /// The keys the file holds, in order: the pool set to read by key.
    pub fn keys(&self) -> Vec<Pubkey> {
        let mut keys: Vec<Pubkey> = self
            .cache
            .as_ref()
            .map(|cache| cache.entries().map(|entry| entry.key).collect())
            .unwrap_or_default();
        keys.sort_unstable();
        keys
    }

    pub fn start(&self) -> &Start {
        &self.start
    }

    pub fn start_mut(&mut self) -> &mut Start {
        &mut self.start
    }

    pub fn cache(&self) -> Option<&Cache> {
        self.cache.as_ref()
    }

    /// Something happened that may let L move.
    pub fn note_progress(&mut self) {
        self.try_advance = true;
    }

    /// A `CAUGHT_UP` record arrived: L or P may move, and a stored fill may
    /// complete.
    pub fn note_caught_up(&mut self) {
        self.try_advance = true;
        self.try_fill_complete = true;
    }

    /// Whether `key` needs a store: the file does not hold it, or holds
    /// it with another owner or length, and not from a later slot.
    fn stores(&self, key: &Pubkey, owner: &Pubkey, len: u64, slot: u64) -> bool {
        match self.cache.as_ref().and_then(|cache| cache.get(key)) {
            None => true,
            Some(entry) => {
                entry.slot <= slot
                    && (entry.owner != *owner
                        || u64::try_from(entry.data.len()).unwrap_or(u64::MAX) != len)
            }
        }
    }

    /// Stores an entry. Any refusal by the file — whether for a new key or an
    /// update of an existing one — marks entries missing and transitions the
    /// start tracker to `NotKept` so stale data is never committed as complete.
    fn put(&mut self, key: &Pubkey, owner: &Pubkey, slot: u64, data: &[u8]) -> PutOutcome {
        let Some(cache) = self.cache.as_mut() else {
            return PutOutcome::Refused;
        };
        match cache.put(key, owner, slot, data) {
            Ok(Put::Added) => PutOutcome::Added,
            Ok(Put::Updated) => PutOutcome::Updated,
            Err(_) => {
                // Whether new or an update of an existing key, the new state
                // could not be stored: mark the file incomplete and move this
                // run to `NotKept`.
                self.refused_new = self.refused_new.saturating_add(1);
                self.note_missing();
                PutOutcome::Refused
            }
        }
    }

    fn release(&mut self, key: &Pubkey) {
        if self.start.held_slot(key).is_some() {
            self.start.release(key);
            self.try_advance = true;
        }
    }

    /// A write of an account that an owner program owns (`pool`), or of
    /// one the file holds, in a record of `bank` (slot and id).
    /// `complete`: the record carries all of the account's data.
    pub fn on_write(
        &mut self,
        write: &AccountWriteView<'_>,
        pool: bool,
        complete: bool,
        bank: (u64, u64),
        root_slot: Option<u64>,
    ) {
        let Some(cache) = self.cache.as_ref() else {
            return;
        };
        let fixed = &write.fixed;
        let key = fixed.pubkey;
        let known = cache.contains(&key);
        let gone = !pool || fixed.missing() || fixed.closed() || fixed.lamports == 0;
        if gone {
            if known {
                self.put_in_doubt(key, root_slot, bank.0);
            }
            return;
        }
        if !complete {
            // The mirror reads the key from the next frozen bank.
            if !known {
                self.start.hold(&key, bank.0);
            }
            return;
        }
        let data = write.data();
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if self.stores(&key, &fixed.owner, len, bank.0) {
            match self.put(&key, &fixed.owner, bank.0, data) {
                PutOutcome::Added => {
                    // Its close may have come before it, on another ring, and the
                    // bank may be dropped.
                    self.put_in_doubt(key, root_slot, bank.0);
                    self.release(&key);
                }
                PutOutcome::Updated => self.release(&key),
                PutOutcome::Refused => {}
            }
        } else {
            self.release(&key);
        }
    }

    /// A `GetChangedAccounts` reply names `key` as stored by a frozen bank
    /// at `slot`. Returns whether the key has to be read: it is new to the
    /// file or its owner or length changed. It is then held until it is.
    pub fn on_listed(&mut self, key: &Pubkey, owner: &Pubkey, data_len: u64, slot: u64) -> bool {
        if self.cache.is_none() || !self.stores(key, owner, data_len, slot) {
            return false;
        }
        self.start.hold(key, slot);
        true
    }

    /// The key that was just held cannot be read (the watch list is
    /// full): the pool set lacks it, and the file says so.
    pub fn cannot_read(&mut self, key: &Pubkey) {
        self.start.release(key);
        self.unread = self.unread.saturating_add(1);
        self.note_missing();
        // L may have waited for it, and it stays where it is now.
        self.try_advance = true;
    }

    /// The pool set lacks an account for a bound of the module. The file
    /// keeps that for the next start, and this one is incomplete too.
    pub fn note_missing(&mut self) {
        if let Some(cache) = self.cache.as_mut() {
            cache.note_entry_missing();
            self.start.on_entry_missing();
        }
    }

    /// The module has no room to track `key`, which a record brought: it
    /// is never read by key. What was held for that read is given up.
    pub fn not_tracked(&mut self, key: &Pubkey) {
        if self.start.held_slot(key).is_some() {
            self.cannot_read(key);
        } else {
            self.note_missing();
        }
    }

    /// A complete read by key in a frozen bank of slot `read_slot`:
    /// `version` is what `key` is there. The bank may be above the root, so
    /// nothing is decided here: an account that it has is stored like one
    /// that a record brings, one that it does not have is only put in
    /// doubt, from a root at that slot on.
    pub fn on_read(&mut self, view: View<'_>, key: &Pubkey, version: &Version, read_slot: u64) {
        let root_slot = view.tree.root_slot();
        if view.alive(version) {
            let stored = self.store_read(view, key, version, read_slot);
            // The file has the key as read: L need not wait for it.
            if stored
                && self
                    .start
                    .held_slot(key)
                    .is_some_and(|slot| slot <= read_slot)
                && self.cache.as_ref().is_some_and(|cache| cache.contains(key))
            {
                self.release(key);
            }
        } else if self.cache.as_ref().is_some_and(|cache| cache.contains(key)) {
            self.put_in_doubt(*key, root_slot, read_slot);
        }
        if self
            .doubt
            .get(key)
            .is_some_and(|decided_from| root_slot >= Some(*decided_from))
        {
            self.decide(view, key);
        }
    }

    /// Stores what a read of `key` found alive, if the file lacks it or has
    /// it with another owner or length. Returns `false` if no cache is open or
    /// the cache file refused the store.
    fn store_read(
        &mut self,
        view: View<'_>,
        key: &Pubkey,
        version: &Version,
        read_slot: u64,
    ) -> bool {
        if self.cache.is_none() {
            return false;
        }
        let AccountState::Present { owner, data, .. } = &version.state else {
            return true;
        };
        let outcome = match data {
            Some(data) => {
                let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                if self.stores(key, owner, len, read_slot) {
                    Some(self.put(key, owner, read_slot, data))
                } else {
                    None
                }
            }
            // Longer than the module reads: the key alone, unless the file
            // has it already.
            None => {
                if !self.cache.as_ref().is_some_and(|cache| cache.contains(key)) {
                    Some(self.put(key, owner, read_slot, &[]))
                } else {
                    None
                }
            }
        };
        if outcome == Some(PutOutcome::Refused) {
            return false;
        }
        // One that a record or a list brought (it was held for this read),
        // or that a later bank has closed already. Any other new entry is
        // decided with all the others when the root is there: many can
        // come at once, and they must not take the room of the doubts.
        if outcome == Some(PutOutcome::Added)
            && (self.start.held_slot(key).is_some() || view.says_above(key, false))
        {
            self.put_in_doubt(*key, view.tree.root_slot(), read_slot);
        }
        true
    }

    /// Decides about a key that is held for a slot at or below the root,
    /// from what is known of it at the root. `false` if that is not known:
    /// it is to be read. `in_vain`: a read does not bring its data.
    pub fn decide_held(&mut self, view: View<'_>, key: &Pubkey, in_vain: bool) -> bool {
        if self.is_not_kept() {
            return true;
        }
        let (Some(root), Some(root_slot)) = (view.tree.root(), view.tree.root_slot()) else {
            return true;
        };
        let at_root = view.versions.known_at(view.tree, key, root);
        let Some(version) = at_root.version.filter(|_| at_root.trusted || in_vain) else {
            return false;
        };
        if view.alive(version) {
            if self.store_read(view, key, version, root_slot) {
                self.release(key);
            }
            return true;
        }
        if !at_root.trusted {
            return false;
        }
        self.release(key);
        // Gone, and a bank above the root has it: without its data, or the
        // file would have it. It is still to be stored.
        if !self.cache.as_ref().is_some_and(|cache| cache.contains(key))
            && view.says_above(key, true)
        {
            self.start.hold(key, root_slot.saturating_add(1));
        }
        true
    }

    /// `key`, which the file holds, may be gone, by what a bank of `slot`
    /// says. Decided from the next root on, and not before a root at that
    /// slot: below it the root may not know the account, and each root would
    /// read it by key for nothing. Without room for it the entry stays and
    /// is counted.
    fn put_in_doubt(&mut self, key: Pubkey, root_slot: Option<u64>, slot: u64) {
        if self.doubt.contains_key(&key) {
            return;
        }
        if self.doubt.len() >= MAX_DOUBT {
            self.doubt_full = self.doubt_full.saturating_add(1);
            return;
        }
        let next_root = root_slot.map_or(0, |root| root.saturating_add(1));
        let decided_from = next_root.max(slot);
        self.doubt.insert(key, decided_from);
    }

    /// Whether an account in doubt is gone, from its state at the root.
    fn decide(&mut self, view: View<'_>, key: &Pubkey) -> Verdict {
        let (Some(root), Some(root_slot)) = (view.tree.root(), view.tree.root_slot()) else {
            return Verdict::Later;
        };
        // Only a subscribed owner program can make it a pool account
        // again, and then a record of that is here.
        let at_root = view
            .versions
            .resolve_with(view.tree, key, root, Absent::SubscribedCreates);
        if !at_root.trusted {
            return Verdict::Unsure;
        }
        let here = at_root.version.is_some_and(|version| view.alive(version));
        if view.says_above(key, !here) {
            return Verdict::Later;
        }
        if !here && let Some(cache) = self.cache.as_mut() {
            if cache.get(key).is_some_and(|entry| entry.slot > root_slot) {
                return Verdict::Later;
            }
            cache.remove(key);
        }
        self.doubt.remove(key);
        Verdict::Over
    }

    /// The root may have moved. Goes through the accounts in doubt, at
    /// most [`DOUBTS_PER_CALL`] of them in one call.
    pub fn check_doubts(&mut self, view: View<'_>) {
        let (root, root_slot) = (view.tree.root(), view.tree.root_slot());
        if self.doubt_root != root {
            self.doubt_root = root;
            self.doubt_left = self.doubt.len();
            self.unsure.clear();
        }
        for _ in 0..self.doubt_left.min(DOUBTS_PER_CALL) {
            self.doubt_left = self.doubt_left.saturating_sub(1);
            let next = self
                .doubt
                .range((Bound::Excluded(self.doubt_at), Bound::Unbounded))
                .next()
                .or_else(|| self.doubt.first_key_value());
            let Some((key, decided_from)) = next.map(|(key, slot)| (*key, *slot)) else {
                self.doubt_left = 0;
                return;
            };
            self.doubt_at = key;
            if root_slot.is_some_and(|slot| slot >= decided_from)
                && matches!(self.decide(view, &key), Verdict::Unsure)
            {
                self.unsure.push(key);
            }
        }
    }

    /// Accounts in doubt to read by key at the root: one query of them.
    pub fn take_unsure(&mut self) -> Vec<Pubkey> {
        let mut keys = Vec::new();
        while keys.len() < usize::from(MAX_QUERY_KEYS)
            && let Some(key) = self.unsure.pop()
        {
            // Not those that another read has decided about meanwhile.
            if self.doubt.contains_key(&key) {
                keys.push(key);
            }
        }
        keys
    }

    /// Whether the module is to ask `GetBanks` so that the provisional slot
    /// can begin. Not before the stand-in for the first fill was used.
    pub fn needs_banks(&mut self, now: u64) -> bool {
        #[cfg(feature = "test-args")]
        if self.test_only_assume_empty
            && self.start.gap() == Gap::Incomplete(Incomplete::NoStart)
            && self
                .cache
                .as_ref()
                .is_some_and(|cache| cache.ledger_stated() && !cache.entries_missing())
        {
            return false;
        }
        self.cache.is_some() && self.start.needs_banks(now)
    }

    /// The root moved.
    pub fn on_rooted(&mut self) {
        self.try_advance = true;
    }

    /// Whether an account could not be kept in this run (`Incomplete::NotKept`).
    pub fn is_not_kept(&self) -> bool {
        self.start.gap() == Gap::Incomplete(Incomplete::NotKept)
    }

    /// Ensures the fill intake thread matches the gap state: starts one when
    /// the gap becomes incomplete (other than `NotKept`) under a stated shred
    /// version, and withdraws it on `NotKept` without moving `L` or clearing
    /// the missing mark.
    pub fn ensure_intake(&mut self) -> Option<(u32, String)> {
        if self.is_not_kept() {
            return self.withdraw_fill().map(|line| (LOG_WARN, line));
        }
        if !matches!(self.start.gap(), Gap::Incomplete(_)) {
            return None;
        }
        let (Some(dir), Some(sv)) = (&self.fill_dir, self.shred_version) else {
            return None;
        };
        if !self.cache.as_ref().is_some_and(Cache::ledger_stated) {
            return None;
        }
        if self.intake.as_ref().is_some_and(|intake| !intake.is_done()) {
            return None;
        }
        #[cfg(feature = "test-args")]
        if self.test_only_assume_empty
            && self.start.gap() == Gap::Incomplete(Incomplete::NoStart)
            && self
                .cache
                .as_ref()
                .is_some_and(|cache| !cache.entries_missing())
        {
            return None;
        }
        match Intake::start(dir, self.fill_filter.clone(), sv, FILL_PERIOD) {
            Ok(intake) => {
                self.intake = Some(intake);
                self.fill_need = None;
                self.fill_start_failed = false;
                None
            }
            Err(error) => {
                if !self.fill_start_failed {
                    self.fill_start_failed = true;
                    Some((
                        LOG_WARN,
                        format!("placeholder: fill: cannot start intake thread: {error}"),
                    ))
                } else {
                    None
                }
            }
        }
    }

    /// Withdraws any active fill request after [`Incomplete::NotKept`], without
    /// moving `L` and without clearing the missing mark. Logs once with what to
    /// raise.
    pub fn withdraw_fill(&mut self) -> Option<String> {
        self.fill_need = None;
        let had_active = self.intake.as_ref().is_some_and(|intake| !intake.is_done());
        if let Some(intake) = self.intake.as_mut() {
            intake.complete();
        }
        if !self.fill_withdrawn && (had_active || self.fill_dir.is_some()) {
            self.fill_withdrawn = true;
            Some(
                "placeholder: fill request withdrawn: an account could not be kept; raise \
                 cache_entries, cache_bytes, or reduce owners and restart"
                    .to_owned(),
            )
        } else {
            None
        }
    }

    /// Updates `Intake::need` when `P` begins (or begins again with a new `S`)
    /// or when `has_through` changes.
    pub fn sync_fill_need(&mut self) {
        if self.is_not_kept() || !matches!(self.start.gap(), Gap::Incomplete(_)) {
            return;
        }
        let (Some(intake), Some(s), Some(cache)) = (
            self.intake.as_mut().filter(|intake| !intake.is_done()),
            self.start.fill_from_slot(),
            self.cache.as_ref(),
        ) else {
            return;
        };
        let has_through = cache
            .last_complete_slot()
            .filter(|_| !cache.entries_missing());
        if self.fill_need != Some((s, has_through)) {
            self.fill_need = Some((s, has_through));
            intake.need(s, has_through);
        }
    }

    /// Whether the fill intake needs a `SLOT_HASHES` sysvar read at `root_slot`.
    pub fn wants_slot_hashes(&self, root_slot: u64) -> bool {
        self.intake
            .as_ref()
            .is_some_and(|intake| intake.wants_slot_hashes(root_slot))
    }

    /// Hands a `SLOT_HASHES` sysvar read at `root_slot` to the fill intake.
    pub fn on_slot_hashes(&mut self, root_slot: u64, data: &[u8]) -> bool {
        self.intake
            .as_mut()
            .is_some_and(|intake| intake.on_slot_hashes(root_slot, data))
    }

    /// One non-blocking poll of the fill intake. Holds hash comparison while a
    /// `SLOT_HASHES` read is due so a good result is not refused before the
    /// first sysvar read completes.
    pub fn poll_intake(&mut self, root_slot: Option<u64>) -> Option<Step> {
        let intake = self.intake.as_mut()?;
        if intake.is_done() {
            return None;
        }
        let poll_root = match root_slot {
            Some(slot) if !intake.wants_slot_hashes(slot) => slot,
            _ => 0,
        };
        let step = intake.poll(poll_root);
        if matches!(step, Step::Stored { .. }) {
            self.try_fill_complete = true;
        }
        Some(step)
    }

    /// The slot of the stored fill result, if any.
    pub fn fill_stored(&self) -> Option<u64> {
        self.intake.as_ref().and_then(Intake::stored)
    }

    /// Whether a fill entry for `key` at `slot` supersedes what the file holds.
    /// Higher slot wins; on an equal slot the file wins.
    pub fn would_store_fill(&self, key: &Pubkey, slot: u64) -> bool {
        self.cache
            .as_ref()
            .is_some_and(|cache| cache.get(key).is_none_or(|entry| entry.slot < slot))
    }

    /// Stores one entry of a fill result under the rule that the higher slot
    /// wins and the file wins on an equal slot. Returns whether the entry was
    /// stored.
    ///
    /// When the mirror already knows `key` as closed/missing or owned by
    /// another program at the root or above, the entry is placed in doubt from
    /// `tip_slot` on so it leaves the file once rooted; otherwise the mirror
    /// reads `key` by key at or above `tip_slot` and [`Pools::on_read`] puts
    /// it in doubt if it is gone.
    pub fn store_fill_entry(
        &mut self,
        view: View<'_>,
        (key, owner, slot, data): (&Pubkey, &Pubkey, u64, &[u8]),
        tip_slot: u64,
    ) -> bool {
        if !self.would_store_fill(key, slot) {
            return false;
        }
        match self.put(key, owner, slot, data) {
            PutOutcome::Added | PutOutcome::Updated => {}
            PutOutcome::Refused => {
                // `put` refused the store (new key or update of an existing
                // key): `entries_missing` and `NotKept` are set.
                return false;
            }
        }
        let root_slot = view.tree.root_slot();
        let not_alive_at_root = view.tree.root().is_some_and(|root| {
            view.versions
                .known_at(view.tree, key, root)
                .version
                .is_some_and(|version| !view.alive(version))
        });
        if not_alive_at_root || view.says_above(key, false) {
            self.put_in_doubt(*key, root_slot, tip_slot);
        }
        true
    }

    /// Completes a fill of `slot` if `Start::fill_complete` accepts it: stores
    /// `L` first, clears the missing mark second, and calls `intake.complete()`
    /// third.
    fn complete_fill_at(&mut self, slot: u64, now: u64) -> Fill {
        let done = self.start.fill_complete(slot);
        if done == Fill::Done {
            if let (Some(cache), Some(l)) = (self.cache.as_mut(), self.start.last_complete_slot()) {
                let stored = cache.set_last_complete_slot(l);
                debug_assert!(stored, "fill completed without a stated ledger");
                let cleared = cache.clear_entries_missing();
                debug_assert!(cleared, "fill completed without a stated ledger");
                self.l_since_ns = Some(now);
            }
            if let Some(intake) = self.intake.as_mut() {
                intake.complete();
            }
            self.provisional = None;
            self.fill_need = None;
            self.try_advance = true;
        }
        done
    }

    /// Calls `Start::fill_complete(A)` when `intake.stored()` has a result and
    /// `CAUGHT_UP`, `Step::Stored`, or a move of `P` occurred.
    pub fn try_complete_fill(&mut self, now: u64) -> Option<(u32, String)> {
        if !core::mem::take(&mut self.try_fill_complete) {
            return None;
        }
        let a = self.fill_stored()?;
        match self.complete_fill_at(a, now) {
            Fill::Done => Some((
                LOG_INFO,
                format!(
                    "placeholder: fill: pool set complete from archive of slot {a}, l={}",
                    slot_text(self.start.last_complete_slot()),
                ),
            )),
            Fill::NotReached => None,
            Fill::BelowS => {
                self.sync_fill_need();
                None
            }
            Fill::NotKept => self.withdraw_fill().map(|line| (LOG_WARN, line)),
        }
    }

    /// Tests of this crate (`file_model`), delegating to the same completion
    /// order (`L`, then clear mark, then `intake.complete()`).
    #[cfg(all(test, feature = "test-args"))]
    pub(crate) fn fill_end(&mut self, slot: u64, now: u64) -> Fill {
        self.complete_fill_at(slot, now)
    }

    /// TEST ONLY, in place of the first fill (`cache_assume_empty`): with
    /// the mirror settled at a root of `root_slot`, on a file that this
    /// start made and that has neither a last complete slot nor the mark
    /// of missing entries, the pool set is taken to be whole up to that
    /// slot. Returns the slot if it did that. It never does it for a file
    /// that existed and never clears the mark.
    #[cfg(feature = "test-args")]
    pub fn test_only_assume_filled(&mut self, root_slot: u64) -> Option<u64> {
        if !self.test_only_assume_empty || self.start.gap() != Gap::Incomplete(Incomplete::NoStart)
        {
            return None;
        }
        let cache = self.cache.as_mut()?;
        // Not without a stated shred version either: such a file keeps
        // no L.
        if cache.last_complete_slot().is_some() || cache.entries_missing() || !cache.ledger_stated()
        {
            return None;
        }
        let slot = self.start.test_only_assume_whole(root_slot)?;
        let stored = cache.set_last_complete_slot(slot);
        debug_assert!(stored, "checked above");
        self.try_advance = true;
        Some(slot)
    }

    /// Moves L if something happened that may allow it, in the tracker
    /// and then in the file, but not above `limit`
    /// ([`crate::mirror::Mirror`]'s `l_limit`): above it is a short bank that
    /// no read has made good. That bank may have made an account that no
    /// record names, or made one again that a read of a bank below it found
    /// missing, and the next start would not ask for a bank below L. An
    /// account that a record names without its data is no reason to wait
    /// here; it is held by its key if the file lacks it.
    pub fn advance(&mut self, limit: Option<u64>, now: u64) {
        self.l_since_ns.get_or_insert(now);
        let Some(limit) = limit else {
            return;
        };
        if !core::mem::take(&mut self.try_advance) {
            return;
        }
        let moved = self.start.advance_to(limit);
        let p_before = self.provisional;
        self.see_provisional(now);
        if self.provisional != p_before && self.fill_stored().is_some() {
            self.try_fill_complete = true;
        }
        if let Some(slot) = moved
            && let Some(cache) = self.cache.as_mut()
        {
            // The tracker moves L only from an L of the file, and a file
            // opened without a stated shred version has none: this store
            // is never refused.
            let stored = cache.set_last_complete_slot(slot);
            debug_assert!(stored, "L moved without an L in the file");
            self.l_since_ns = Some(now);
        }
    }

    /// P may have begun, moved or gone. Returns whether it began: then the
    /// archive for a fill has to reach the new S.
    fn see_provisional(&mut self, now: u64) -> bool {
        let seen = self
            .start
            .provisional_slot()
            .zip(self.start.fill_from_slot());
        if seen == self.provisional {
            return false;
        }
        let began = seen.map(|(_, s)| s) != self.provisional.map(|(_, s)| s);
        self.provisional = seen;
        self.p_since_ns = now;
        seen.is_some() && began
    }

    /// The line for the log when the provisional slot began.
    pub fn provisional_began(&mut self, now: u64) -> Option<String> {
        if !self.see_provisional(now) {
            return None;
        }
        self.try_advance = true;
        let (p, s) = self.provisional?;
        Some(format!(
            "placeholder: pool set: provisional slot begins at {p}; a fill needs an archive of \
             slot {s} or later"
        ))
    }

    /// The state of the gap. It is not closed while a bank at or below the
    /// root is short and not made good by a read of the known keys
    /// ([`crate::mirror::Mirror::short_at_root`]): an account may have been
    /// closed in a bank whose records did not all come, and only that read
    /// says so.
    pub fn gap(&self, short: bool) -> Gap {
        match self.start.gap() {
            Gap::Complete if short => Gap::Pending,
            gap => gap,
        }
    }

    /// The gap state if it changed since it was last asked for here, as a
    /// line for the log.
    pub fn state_change(&mut self, short: bool) -> Option<String> {
        let gap = self.gap(short);
        if self.logged == Some(gap) {
            return None;
        }
        self.logged = Some(gap);
        let l = slot_text(self.start.last_complete_slot());
        Some(match gap {
            Gap::Pending => format!("placeholder: pool set: gap open, l={l}"),
            Gap::Complete => format!("placeholder: pool set: gap closed, l={l}"),
            Gap::Incomplete(why) => {
                let more = if why == Incomplete::NotKept {
                    ". An account could not be kept: the file (cache_entries, cache_bytes) or the \
                     list of accounts of the module is full. No fill helps before a restart with \
                     more room"
                } else {
                    ""
                };
                format!("placeholder: pool set incomplete ({why:?}), l={l}; running on{more}")
            }
        })
    }

    /// Gauges for the report.
    pub fn publish(&self, stats: &Stats, short: bool, root_slot: Option<u64>, now: u64) {
        let pools = &stats.pools;
        pools.cache.set(match self.report.state {
            State::Created => 1,
            State::Kept => 2,
            State::Emptied(_) => 3,
            State::Unavailable(_) => 4,
        });
        if let Some(cache) = &self.cache {
            let counters = cache.counters();
            pools.entries.set(cache.len());
            pools.free_bytes.set(cache.data_bytes().1);
            pools.added.set(counters.added);
            pools.updated.set(counters.updated);
            pools.removed.set(counters.removed);
            pools.full.set(counters.full);
            pools.too_large.set(counters.too_large);
            pools
                .entries_missing
                .set(u64::from(cache.entries_missing()));
        }
        pools.refused_new.set(self.refused_new);
        pools.unread.set(self.unread);
        let (gap, why) = match self.gap(short) {
            Gap::Pending => (0, 0),
            Gap::Complete => (1, 0),
            Gap::Incomplete(why) => (
                2,
                match why {
                    Incomplete::NoStart => 1,
                    Incomplete::EntriesMissing => 2,
                    Incomplete::NotAvailable => 3,
                    Incomplete::Aborted => 4,
                    Incomplete::BankGone => 5,
                    Incomplete::NoRequest => 6,
                    Incomplete::Bound => 7,
                    Incomplete::NotKept => 8,
                },
            ),
        };
        pools.gap.set(gap);
        pools.why.set(why);
        pools
            .l
            .set(self.start.last_complete_slot().unwrap_or(u64::MAX));
        pools.l_age_s.set(
            self.l_since_ns
                .filter(|_| self.start.last_complete_slot().is_some())
                .map_or(u64::MAX, |since| {
                    Duration::from_nanos(now.saturating_sub(since)).as_secs()
                }),
        );
        pools.l_behind.set(
            root_slot
                .zip(self.start.last_complete_slot())
                .map_or(u64::MAX, |(root, l)| root.saturating_sub(l)),
        );
        let (p, s) = self.provisional.unzip();
        pools.p.set(p.unwrap_or(u64::MAX));
        pools.p_from.set(s.unwrap_or(u64::MAX));
        pools.p_age_s.set(p.map_or(u64::MAX, |_| {
            Duration::from_nanos(now.saturating_sub(self.p_since_ns)).as_secs()
        }));
        // P begins at the tip, above the root.
        pools.p_behind.set(
            root_slot
                .zip(p)
                .map_or(u64::MAX, |(root, p)| root.saturating_sub(p)),
        );
        pools
            .held
            .set(u64::try_from(self.start.held()).unwrap_or(u64::MAX));
        pools
            .doubt
            .set(u64::try_from(self.doubt.len()).unwrap_or(u64::MAX));
        pools.doubt_full.set(self.doubt_full);
        let counters = self.start.counters();
        pools.asked_from.set(counters.asked_from);
        pools.asked_by_id.set(counters.asked_by_id);
        pools.complete.set(counters.complete);
        pools.aborted.set(counters.aborted);
        pools.reply_losses.set(counters.reply_losses);
        pools.timeouts.set(counters.timeouts);
        pools.sealed_clean.set(counters.sealed_clean);
        pools.sealed_unclean.set(counters.sealed_unclean);
        pools.answered.set(counters.answered);
        pools.broken_chains.set(counters.broken_chains);
        pools.advances.set(counters.advances);
        pools.caught_up.set(counters.caught_up);
        pools.p_begun.set(counters.p_begun);
        pools.p_given_up.set(counters.p_given_up);
    }

    /// The entries of the file as text, one line each, sorted by key: for
    /// comparisons in tests.
    pub fn dump_entries(&self, out: &mut String) {
        let Some(cache) = &self.cache else {
            return;
        };
        let mut entries: Vec<_> = cache.entries().collect();
        entries.sort_unstable_by_key(|entry| entry.key);
        for entry in entries {
            let _ = writeln!(
                out,
                "entry {} owner={} slot={} len={} sum={:016x}",
                hex_key(&entry.key),
                hex_key(&entry.owner),
                entry.slot,
                entry.data.len(),
                file::sum(0, entry.data),
            );
        }
    }
}

/// A slot, or `-` for none.
pub fn slot_text(slot: Option<u64>) -> String {
    slot.map_or_else(|| "-".to_owned(), |slot| slot.to_string())
}
