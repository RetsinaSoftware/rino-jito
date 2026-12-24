//! The questions the recorder asks, so that the recording holds what a
//! replay starts from: the banks, then the accounts of the key list.
//!
//! The answers are records like all others and are in the file for that.
//! This module only looks at them to know what to ask next, and says with a
//! [`Mark`] from where on the recording is complete:
//!
//! 1. Once the subscription is active, `GetBanks`. A bank that is not in
//!    the answer was made later, so every store to it was seen. Of those
//!    that are, the highest slot is `from_slot`.
//! 2. When the root has reached `from_slot`, `GetAccounts` of the current
//!    root for all keys, one request at a time. Every bank above that root
//!    is one whose stores were all seen.
//! 3. A mark.
//!
//! After a loss, and after records were dropped, it starts again at 1.

use {
    crate::{settings::Pubkey, tape::Shared},
    mev_api::{
        abi::{Host, Record},
        wire::{
            BankEventKind, FeedItem, FeedRecord, KIND_BANK_EVENT, KIND_BANKS_REPLY, KIND_LOSS,
            KIND_QUERY_REPLY, KIND_SUBSCRIPTION_ACTIVE, LOSS_FLAG_DESHRED, MAX_QUERY_KEYS,
        },
    },
    mev_feed_file::Mark,
    std::sync::{Arc, atomic::Ordering},
};

/// An answer that has not come after this time is asked for again.
const ANSWER_NS: u64 = 5_000_000_000;
/// Quiet time after a loss, and between two tries of a refused question.
const PAUSE_NS: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The subscription is not active yet.
    Waiting,
    /// Ask for the banks at this time.
    Pause(u64),
    /// Asked at this time.
    Banks(u64),
    /// For the root to reach `from_slot`.
    Root,
    Keys(u64),
    /// All read: the mark is due.
    Mark,
    Done,
}

pub struct Fill {
    keys: Vec<Pubkey>,
    sub_version: u64,
    shared: Arc<Shared>,
    phase: Phase,
    query_id: u64,
    from_slot: u64,
    root_slot: u64,
    /// Keys of the round that are read, and those asked for now.
    read: usize,
    asked: usize,
}

impl Fill {
    pub fn new(keys: Vec<Pubkey>, sub_version: u64, shared: Arc<Shared>) -> Self {
        Self {
            keys,
            sub_version,
            shared,
            phase: Phase::Waiting,
            // The runner's own startup request has id 0.
            query_id: 0,
            from_slot: 0,
            root_slot: 0,
            read: 0,
            asked: 0,
        }
    }

    /// Records are missing: what was read may be older than what is
    /// missing.
    pub fn restart(&mut self, now: u64) {
        if self.phase != Phase::Waiting {
            self.phase = Phase::Pause(now.saturating_add(PAUSE_NS));
        }
    }

    /// Looks at a record. Most are none of its business.
    pub fn on_record(&mut self, record: &Record<'_>, now: u64) {
        if !matches!(
            record.kind,
            KIND_SUBSCRIPTION_ACTIVE
                | KIND_BANK_EVENT
                | KIND_BANKS_REPLY
                | KIND_QUERY_REPLY
                | KIND_LOSS
        ) {
            return;
        }
        let flags = record.flags;
        let Ok(FeedItem::Known { record, .. }) = record.parse() else {
            return;
        };
        match record {
            FeedRecord::SubscriptionActive(active)
                if active.sub_version == self.sub_version && self.phase == Phase::Waiting =>
            {
                self.phase = Phase::Pause(now);
            }
            FeedRecord::BankEvent(event) if event.kind() == Some(BankEventKind::Rooted) => {
                self.root_slot = self.root_slot.max(event.prefix.slot);
            }
            FeedRecord::Loss(_) if flags & LOSS_FLAG_DESHRED == 0 => self.restart(now),
            FeedRecord::BanksReply(reply)
                if matches!(self.phase, Phase::Banks(_))
                    && reply.fixed.query_id == self.query_id =>
            {
                self.root_slot = self.root_slot.max(reply.fixed.root_slot);
                for bank in reply.banks() {
                    self.from_slot = self.from_slot.max(bank.slot);
                }
                if reply.fixed.aborted() {
                    self.restart(now);
                } else if !reply.fixed.more() {
                    self.phase = Phase::Root;
                }
            }
            FeedRecord::QueryReply(reply)
                if matches!(self.phase, Phase::Keys(_))
                    && reply.fixed.query_id == self.query_id =>
            {
                let fixed = &reply.fixed;
                if fixed.aborted() || fixed.bank_not_found() || fixed.bank_passed() {
                    // The same keys again, after a pause.
                    self.asked = 0;
                    self.phase = Phase::Keys(now);
                } else if !fixed.more() {
                    self.read = self.read.saturating_add(self.asked);
                    self.asked = 0;
                    self.shared.keys_read.store(
                        u64::try_from(self.read).unwrap_or(u64::MAX),
                        Ordering::Relaxed,
                    );
                    self.ask_keys_or_end(now);
                }
            }
            _ => {}
        }
    }

    fn ask_keys_or_end(&mut self, now: u64) {
        self.phase = if self.read >= self.keys.len() {
            Phase::Mark
        } else {
            // At once: `asked` is 0 and the time is past.
            Phase::Keys(now.saturating_sub(ANSWER_NS))
        };
    }

    /// Asks what is due. The end of every callback.
    pub fn poll(&mut self, host: &Host, now: u64) {
        match self.phase {
            Phase::Pause(at) if now >= at => {
                self.read = 0;
                self.asked = 0;
                self.from_slot = 0;
                self.shared.keys_read.store(0, Ordering::Relaxed);
                self.query_id = self.query_id.saturating_add(1);
                self.phase = match host.get_banks(self.query_id) {
                    Ok(()) => Phase::Banks(now),
                    Err(_) => Phase::Pause(now.saturating_add(PAUSE_NS)),
                };
            }
            Phase::Banks(since) if now.saturating_sub(since) >= ANSWER_NS => {
                self.phase = Phase::Pause(now);
            }
            Phase::Root if self.root_slot >= self.from_slot => self.ask_keys_or_end(now),
            Phase::Keys(since) => {
                let wait = if self.asked == 0 { PAUSE_NS } else { ANSWER_NS };
                if now.saturating_sub(since) >= wait {
                    self.ask_keys(host, now);
                }
            }
            _ => {}
        }
    }

    fn ask_keys(&mut self, host: &Host, now: u64) {
        self.query_id = self.query_id.saturating_add(1);
        let rest = self.keys.get(self.read..).unwrap_or(&[]);
        let count = rest.len().min(usize::from(MAX_QUERY_KEYS));
        let asked = host.get_accounts(self.query_id, None, rest.get(..count).unwrap_or(&[]));
        self.asked = if asked.is_ok() { count } else { 0 };
        self.phase = Phase::Keys(now);
    }

    /// The mark, if it is due.
    pub fn due_mark(&self) -> Option<Mark> {
        (self.phase == Phase::Mark).then(|| Mark {
            root_slot: self.root_slot,
            from_slot: self.from_slot,
            keys: u64::try_from(self.read).unwrap_or(u64::MAX),
        })
    }

    pub fn mark_taken(&mut self) {
        self.phase = Phase::Done;
        self.shared.marks.fetch_add(1, Ordering::Relaxed);
    }
}
