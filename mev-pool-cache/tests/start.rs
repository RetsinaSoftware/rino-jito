//! The start of a module with a cache (pool cache design, part C): when
//! the gap is complete and when L, the last complete rooted slot, moves.
//! Each rule has a test that fails without it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    mev_api::{
        account_versions::LossScope,
        wire::{
            BANK_FROZEN, BankEntry, BankEvent, BankEventKind, BanksReply, BanksReplyEncoder,
            BanksReplyView, CHANGED_BANK, CHANGED_DISCARDED, CHANGED_GONE, CHANGED_NOT_FROZEN,
            CHANGED_ROOTED, ChangedAccount, ChangedReply, ChangedReplyEncoder, ChangedReplyView,
            ChangedScope, FeedPrefix, Framing, Origin, REPLY_ABORTED, REPLY_CLOSED_NOT_LISTED,
            REPLY_MORE, REPLY_NOT_AVAILABLE, TX_WRITES_TRUNCATED, TxBody, TxCommit,
            TxCommitEncoder, TxCommitView,
        },
    },
    mev_pool_cache::start::{
        Counters, End, Fill, Gap, Incomplete, MAX_ABORTED, MAX_BANKS, MAX_BY_ID, MAX_UNSEALED,
        REPLY_TIMEOUT_NS, RETRY_NS, Reply, Start,
    },
};

/// `publish_ns` of the activation.
const ACTIVE: u64 = 1_000;
/// L of the file.
const L: u64 = 10;
/// The bank of L, parent of the banks above it.
const BASE: (u64, u64) = (L, 110);
const FROZEN: u8 = 0;

/// A bank of the tests: slot `slot`, id `100 + slot`.
fn bank(slot: u64) -> (u64, u64) {
    (slot, 100 + slot)
}

/// Slot and bank id.
type BankKey = (u64, u64);

struct Rig {
    start: Start,
    now: u64,
    id: u64,
}

impl Rig {
    /// A start with L from the file, subscribed and active.
    fn active() -> Self {
        let mut rig = Self::with(Some(L), false);
        rig.start.on_subscribe_sent(1);
        rig.start.on_subscription_active(1, ACTIVE);
        rig
    }

    fn with(last_complete_slot: Option<u64>, entries_missing: bool) -> Self {
        Self {
            start: Start::new(last_complete_slot, entries_missing),
            now: 1_000_000_000_000,
            id: 0,
        }
    }

    fn event(&mut self, kind: BankEventKind, bank: (u64, u64), parent: (u64, u64), ns: u64) {
        self.start.on_bank_event(&BankEvent {
            prefix: FeedPrefix {
                publish_ns: ns,
                slot: bank.0,
                bank_id: bank.1,
                commit_seq: 0,
            },
            event: kind.to_wire(),
            parent_slot: parent.0,
            parent_bank_id: parent.1,
            ..BankEvent::ZERO
        });
    }

    fn created(&mut self, bank: (u64, u64), parent: (u64, u64), ns: u64) {
        self.event(BankEventKind::Created, bank, parent, ns);
    }

    fn frozen(&mut self, bank: (u64, u64), ns: u64) {
        self.event(BankEventKind::Frozen, bank, (0, 0), ns);
    }

    fn rooted(&mut self, bank: (u64, u64), ns: u64) {
        self.event(BankEventKind::Rooted, bank, (0, 0), ns);
    }

    /// A covered bank: created, frozen and rooted at `ns`, `ns + 10` and
    /// `ns + 20`.
    fn covered(&mut self, bank: (u64, u64), parent: (u64, u64), ns: u64) {
        self.created(bank, parent, ns);
        self.frozen(bank, ns + 10);
        self.rooted(bank, ns + 20);
    }

    /// What the tracker wants to ask a little later, sent under a new id.
    fn ask(&mut self) -> Option<ChangedScope> {
        self.now += RETRY_NS;
        let scope = self.start.poll(self.now)?;
        self.id += 1;
        self.start.sent(self.id, scope, self.now);
        Some(scope)
    }

    /// One record of the reply to request `id`.
    fn record(
        &mut self,
        id: u64,
        bank: Option<((u64, u64), u8)>,
        reply_flags: u8,
        root_slot: u64,
    ) -> Reply {
        let (ids, bank_flags) =
            bank.map_or(((0, 0), 0), |(ids, flags)| (ids, flags | CHANGED_BANK));
        let listed = bank.is_some() && bank_flags & (CHANGED_NOT_FROZEN | CHANGED_GONE) == 0;
        let fixed = ChangedReply {
            prefix: FeedPrefix {
                publish_ns: self.now,
                slot: ids.0,
                bank_id: ids.1,
                commit_seq: 1,
            },
            query_id: id,
            root_slot,
            root_bank_id: 100 + root_slot,
            reply_flags: reply_flags | REPLY_CLOSED_NOT_LISTED,
            bank_flags,
            ..ChangedReply::ZERO
        };
        let mut buf = vec![0u8; 1024];
        let mut encoder = ChangedReplyEncoder::new(&mut buf, &fixed).unwrap();
        if listed && bank_flags & CHANGED_DISCARDED == 0 {
            encoder
                .account(&ChangedAccount {
                    pubkey: [7; 32],
                    owner: [8; 32],
                    lamports: 5,
                    data_len: 8,
                })
                .unwrap();
        }
        let len = encoder.finish().unwrap();
        let view = ChangedReplyView::parse(&buf[..len], Framing::Exact).unwrap();
        self.start.on_changed_reply(&view, self.now)
    }

    /// A record of the reply to the request sent last, with more to come.
    fn more(&mut self, bank: (u64, u64), bank_flags: u8) -> Reply {
        self.record(self.id, Some((bank, bank_flags)), REPLY_MORE, L)
    }

    /// The last record of the reply to the request sent last.
    fn last(&mut self, bank: Option<((u64, u64), u8)>, root_slot: u64) -> Reply {
        self.record(self.id, bank, 0, root_slot)
    }

    /// Asks from L and gets a whole reply that names no bank: the
    /// validator's root is L.
    fn nothing_above_l(&mut self) {
        assert_eq!(self.ask(), Some(ChangedScope::FromSlot(L)));
        assert_eq!(
            self.last(None, L),
            Reply::Last {
                slot: 0,
                list: false,
                end: End::Complete
            }
        );
        assert_eq!(self.start.gap(), Gap::Complete);
    }

    /// The parents of banks that existed before the feed covered them, as
    /// a `BANKS_REPLY` gives them: each `(bank, parent)`.
    fn parents(&mut self, banks: &[(BankKey, BankKey)]) {
        self.banks_reply(0, 0, L, banks);
    }

    /// One record of the reply to the `GetBanks` with `query_id`.
    fn banks_reply(
        &mut self,
        query_id: u64,
        reply_flags: u8,
        root_slot: u64,
        banks: &[(BankKey, BankKey)],
    ) {
        let fixed = BanksReply {
            query_id,
            root_slot,
            root_bank_id: 100 + root_slot,
            reply_flags,
            ..BanksReply::ZERO
        };
        let mut buf = vec![0u8; 4096];
        let mut encoder = BanksReplyEncoder::new(&mut buf, &fixed).unwrap();
        for (bank, parent) in banks {
            encoder
                .bank(&BankEntry {
                    slot: bank.0,
                    bank_id: bank.1,
                    parent_slot: parent.0,
                    parent_bank_id: parent.1,
                    bank_flags: BANK_FROZEN,
                    ..BankEntry::ZERO
                })
                .unwrap();
        }
        let len = encoder.finish().unwrap();
        let view = BanksReplyView::parse(&buf[..len], Framing::Exact).unwrap();
        self.start.on_banks_reply(&view);
    }

    /// The `GetBanks` for the beginning of P, if one is wanted: its id.
    fn ask_banks(&mut self) -> Option<u64> {
        self.now += RETRY_NS;
        if !self.start.needs_banks(self.now) {
            return None;
        }
        self.id += 1;
        self.start.banks_sent(self.id, self.now);
        Some(self.id)
    }

    /// P begins, with an answer that names a root of `root_slot` and no other
    /// bank.
    fn begin(&mut self, root_slot: u64) {
        let id = self.ask_banks().expect("a GetBanks is wanted");
        self.banks_reply(id, 0, root_slot, &[]);
    }

    /// P and S.
    fn p(&self) -> Option<(u64, u64)> {
        self.start
            .provisional_slot()
            .zip(self.start.fill_from_slot())
    }

    /// Without a file: no L. Active, and P has not begun.
    fn without_l() -> Self {
        let mut rig = Self::with(None, false);
        rig.start.on_subscribe_sent(1);
        rig.start.on_subscription_active(1, ACTIVE);
        rig
    }

    /// Everything that can be seen of the state.
    fn seen(&self) -> impl PartialEq + core::fmt::Debug + use<> {
        (
            self.l(),
            self.p(),
            self.start.gap(),
            self.start.counters(),
            self.start.held(),
        )
    }

    /// A commit record of `bank` that lost writes.
    fn truncated_commit(&mut self, bank: (u64, u64), ns: u64) {
        let fixed = TxCommit {
            prefix: FeedPrefix {
                publish_ns: ns,
                slot: bank.0,
                bank_id: bank.1,
                commit_seq: 1,
            },
            tx_flags: Origin::LeaderBanking.to_wire() | TX_WRITES_TRUNCATED,
            ..TxCommit::ZERO
        };
        let body = TxBody {
            num_signers: 1,
            num_static_keys: 1,
            ..TxBody::ZERO
        };
        let mut buf = vec![0u8; 4096];
        let mut encoder = TxCommitEncoder::new(&mut buf, &fixed).unwrap();
        encoder
            .body(&body, |body| body.key(&[5; 32], true))
            .unwrap();
        let len = encoder.finish().unwrap();
        let view = TxCommitView::parse(&buf[..len], Framing::Exact).unwrap();
        assert!(view.fixed.writes_truncated());
        self.start.on_tx_commit(&view);
    }

    fn l(&self) -> Option<u64> {
        self.start.last_complete_slot()
    }
}

fn record(slot: u64, list: bool) -> Reply {
    Reply::Record { slot, list }
}

fn last(slot: u64, list: bool, end: End) -> Reply {
    Reply::Last { slot, list, end }
}

/// The normal update: the validator ran on while the module was replaced.
/// The reply from L names what the module missed; a bank that was not
/// frozen then is asked for by id when it is; from then on the feed covers
/// every bank and L follows the root.
#[test]
fn a_normal_update_closes_the_gap_and_l_follows_the_root() {
    let mut rig = Rig::active();
    assert_eq!(rig.start.gap(), Gap::Pending);
    assert!(rig.start.is_active());
    // 11 is rooted in the validator, 12 frozen, 13 being replayed.
    rig.parents(&[(bank(11), BASE), (bank(12), bank(11)), (bank(13), bank(12))]);
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(rig.ask(), None, "one request at a time");
    assert_eq!(rig.more(bank(11), CHANGED_ROOTED), record(11, true));
    assert_eq!(rig.more(bank(12), FROZEN), record(12, true));
    // Records of a reply to another request change nothing.
    assert_eq!(rig.record(99, None, 0, 50), Reply::Foreign);
    assert_eq!(rig.start.gap(), Gap::Pending);
    assert_eq!(
        rig.last(Some((bank(13), CHANGED_NOT_FROZEN)), 11),
        last(13, false, End::Complete)
    );
    // 13 is not answered yet: the gap stays open and nothing is asked
    // until its `frozen` event.
    assert_eq!(rig.start.gap(), Gap::Pending);
    assert_eq!(rig.ask(), None);
    assert_eq!(rig.start.advance(), None);
    rig.frozen(bank(13), 2_000);
    assert_eq!(rig.start.highest_uncovered_slot(), 13);
    assert_eq!(
        rig.ask(),
        Some(ChangedScope::Bank {
            slot: 13,
            bank_id: 113
        })
    );
    assert_eq!(
        rig.last(Some((bank(13), FROZEN)), 11),
        last(13, true, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Complete);
    assert_eq!(rig.ask(), None);

    // The feed covers 14. Roots arrive; L passes the answered banks but
    // stops only where it saw the bank frozen before a "caught up".
    rig.created(bank(14), bank(13), 3_000);
    rig.frozen(bank(14), 3_100);
    rig.rooted(bank(12), 3_200);
    rig.rooted(bank(13), 3_300);
    assert_eq!(rig.start.advance(), None, "no caught up yet");
    rig.start.on_caught_up(2_500);
    assert_eq!(rig.start.advance(), Some(13));
    assert_eq!(rig.l(), Some(13));
    assert_eq!(rig.start.advance(), None);
    rig.rooted(bank(14), 3_400);
    assert_eq!(rig.start.advance(), None, "14 is not sealed");
    rig.start.on_caught_up(3_500);
    assert_eq!(rig.start.advance(), Some(14));
    assert_eq!(rig.start.gap(), Gap::Complete);
    assert_eq!(
        rig.start.counters(),
        Counters {
            asked_from: 1,
            asked_by_id: 1,
            complete: 2,
            answered: 3,
            sealed_clean: 1,
            sealed_unclean: 1,
            advances: 2,
            caught_up: 2,
            ..Counters::default()
        }
    );
}

/// Covered. A bank whose `created` event is not later than the activation
/// is not covered, whatever its slot: L does not pass it until it is
/// answered. Here it also has a higher slot than a covered bank of another
/// fork, and it is the one that becomes root.
#[test]
fn an_uncovered_bank_that_becomes_root_is_asked_for_before_l_passes_it() {
    let mut rig = Rig::with(Some(L), false);
    rig.start.on_subscribe_sent(1);
    // The leader built 13 before the activation; it is not in bank forks
    // when the request from L is answered, so the reply does not name it.
    rig.created(bank(13), BASE, 900);
    rig.start.on_subscription_active(1, ACTIVE);
    assert_eq!(rig.start.highest_uncovered_slot(), 13);
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(rig.last(None, L), last(0, false, End::Complete));
    assert_eq!(rig.start.gap(), Gap::Pending, "13 has no answer");
    // A covered bank at a lower slot on another fork.
    rig.created(bank(12), BASE, 2_000);
    rig.frozen(bank(12), 2_100);
    rig.frozen(bank(13), 2_500);
    rig.rooted(bank(13), 2_600);
    rig.start.on_caught_up(2_700);
    assert_eq!(
        rig.start.advance(),
        None,
        "13 is neither covered nor answered"
    );
    assert_eq!(rig.l(), Some(L));
    assert_eq!(
        rig.ask(),
        Some(ChangedScope::Bank {
            slot: 13,
            bank_id: 113
        })
    );
    assert_eq!(rig.start.advance(), None);
    assert_eq!(
        rig.last(Some((bank(13), CHANGED_ROOTED)), 13),
        last(13, true, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Complete);
    assert_eq!(rig.start.advance(), Some(13));
}

/// A bank that appears with no `created` event at all is not covered
/// either, and is asked for by id as soon as it is frozen.
#[test]
fn a_bank_without_a_created_event_is_asked_for_by_id() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.frozen(bank(11), 2_000);
    assert_eq!(rig.start.gap(), Gap::Pending);
    assert_eq!(rig.start.highest_uncovered_slot(), 11);
    assert_eq!(
        rig.ask(),
        Some(ChangedScope::Bank {
            slot: 11,
            bank_id: 111
        })
    );
    // Not frozen for the validator yet (the event is published first):
    // asked again.
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_NOT_FROZEN)), L),
        last(11, false, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Pending);
    assert_eq!(
        rig.ask(),
        Some(ChangedScope::Bank {
            slot: 11,
            bank_id: 111
        })
    );
    assert_eq!(
        rig.last(Some((bank(11), FROZEN)), L),
        last(11, true, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Complete);
    // Its parent is not known: the root does not connect to L, so the
    // banks above L are asked for again, and the reply's root does.
    rig.rooted(bank(11), 2_100);
    rig.start.on_caught_up(2_200);
    assert_eq!(rig.start.advance(), None);
    assert_eq!(rig.start.counters().broken_chains, 1);
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_ROOTED)), 11),
        last(11, true, End::Complete)
    );
    assert_eq!(rig.start.advance(), Some(11));
}

/// Clean, and sealed. A `LOSS` on a commit ring is delivered after the
/// `rooted` event of a covered bank, because the runner reads bank events
/// first. L must not have moved: it waits for the "caught up" record, and
/// by then the bank is known to be unclean and is asked for.
#[test]
fn a_loss_delivered_after_rooted_keeps_l_until_the_bank_is_answered() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.covered(bank(11), BASE, 2_000);
    assert_eq!(rig.start.advance(), None, "rooted, but not sealed");
    rig.start.on_loss(LossScope::Accounts, 2_300);
    rig.start.on_caught_up(2_400);
    assert_eq!(rig.start.counters().sealed_unclean, 1);
    assert_eq!(rig.start.advance(), None, "sealed with a loss");
    assert_eq!(rig.start.gap(), Gap::Pending);
    // Step 6: after a loss the banks above L are asked for again.
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(rig.start.advance(), None);
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_ROOTED)), 11),
        last(11, true, End::Complete)
    );
    assert_eq!(rig.start.advance(), Some(11));
    assert_eq!(rig.ask(), None, "11 needs no request by id any more");
    assert_eq!(rig.start.gap(), Gap::Complete);

    // A bank created after the loss is clean again, and one that was
    // sealed before a later loss stays clean.
    rig.covered(bank(12), bank(11), 3_000);
    rig.start.on_caught_up(3_100);
    rig.start.on_loss(LossScope::Accounts, 3_200);
    assert_eq!(rig.start.advance(), Some(12));
    assert_eq!(rig.start.counters().sealed_clean, 1);
    // A loss of bank events or of inject results is not one of writes.
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(12)));
    assert_eq!(rig.last(None, 12), last(0, false, End::Complete));
    rig.created(bank(13), bank(12), 4_000);
    rig.start.on_loss(LossScope::Topology, 4_050);
    rig.start.on_loss(LossScope::Metrics, 4_060);
    rig.frozen(bank(13), 4_100);
    rig.rooted(bank(13), 4_200);
    rig.start.on_caught_up(4_300);
    assert_eq!(rig.ask(), None);
    assert_eq!(rig.start.advance(), Some(13));
}

/// Clean. A commit record that lost writes makes its bank unclean; the
/// bank is asked for by id once it is frozen.
#[test]
fn a_truncated_commit_makes_its_bank_unclean() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.created(bank(11), BASE, 2_000);
    rig.truncated_commit(bank(11), 2_050);
    // Step 6 again: the request from L names 11 as not frozen.
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_NOT_FROZEN)), L),
        last(11, false, End::Complete)
    );
    rig.frozen(bank(11), 2_100);
    rig.rooted(bank(11), 2_200);
    rig.start.on_caught_up(2_300);
    assert_eq!(rig.start.counters().sealed_unclean, 1);
    assert_eq!(rig.start.advance(), None);
    assert_eq!(
        rig.ask(),
        Some(ChangedScope::Bank {
            slot: 11,
            bank_id: 111
        })
    );
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_ROOTED)), 11),
        last(11, true, End::Complete)
    );
    assert_eq!(rig.start.advance(), Some(11));
}

/// Caught up. L stops only at a bank whose `frozen` event was published
/// before T of the newest "caught up" record, also when the bank is
/// answered.
#[test]
fn l_stops_only_where_the_feed_has_caught_up() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.start.on_caught_up(1_500);
    rig.covered(bank(11), BASE, 2_000);
    rig.covered(bank(12), bank(11), 3_000);
    // Caught up to a time between the two `frozen` events.
    rig.start.on_caught_up(2_500);
    assert_eq!(rig.start.advance(), Some(11));
    // T equal to the time of `frozen` is not later than it.
    rig.start.on_caught_up(3_010);
    assert_eq!(rig.start.advance(), None);
    rig.start.on_caught_up(3_011);
    assert_eq!(rig.start.advance(), Some(12));
    // An answered bank, seen frozen after the newest T: L waits there
    // too. An older T after a newer one changes nothing.
    rig.parents(&[(bank(13), bank(12))]);
    rig.frozen(bank(13), 4_000);
    assert_eq!(
        rig.ask(),
        Some(ChangedScope::Bank {
            slot: 13,
            bank_id: 113
        })
    );
    assert_eq!(
        rig.last(Some((bank(13), FROZEN)), 12),
        last(13, true, End::Complete)
    );
    rig.rooted(bank(13), 4_100);
    assert_eq!(rig.start.advance(), None);
    rig.start.on_caught_up(3_000);
    assert_eq!(rig.start.advance(), None);
    rig.start.on_caught_up(4_001);
    assert_eq!(rig.start.advance(), Some(13));
}

/// Stored. L does not reach a slot while a key of that slot or a lower
/// one is held.
#[test]
fn l_waits_for_held_keys() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.covered(bank(11), BASE, 2_000);
    rig.covered(bank(12), bank(11), 3_000);
    rig.covered(bank(13), bank(12), 4_000);
    rig.start.on_caught_up(5_000);
    let (a, b) = ([1; 32], [2; 32]);
    rig.start.hold(&a, 12);
    rig.start.hold(&b, 13);
    // A second hold keeps the lower slot.
    rig.start.hold(&b, 12);
    rig.start.hold(&b, 14);
    assert_eq!(rig.start.held(), 2);
    assert_eq!(rig.start.advance(), Some(11));
    rig.start.release(&a);
    assert_eq!(rig.start.advance(), None, "b is held at 12");
    rig.start.release(&b);
    rig.start.release(&b);
    assert_eq!(rig.start.held(), 0);
    assert_eq!(rig.start.advance(), Some(13));
}

/// A gap across a root advance with a skipped slot: L passes the rooted
/// banks the reply named, in one step, to the first bank it saw frozen.
#[test]
fn a_gap_with_a_skipped_slot_is_passed_in_one_step() {
    let mut rig = Rig::active();
    rig.parents(&[(bank(11), BASE), (bank(13), bank(11)), (bank(14), bank(13))]);
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(rig.more(bank(11), CHANGED_ROOTED), record(11, true));
    assert_eq!(rig.more(bank(13), CHANGED_ROOTED), record(13, true));
    assert_eq!(
        rig.last(Some((bank(14), FROZEN)), 13),
        last(14, true, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Complete);
    rig.start.on_caught_up(1_900);
    assert_eq!(rig.start.advance(), None, "no bank above L was seen frozen");
    rig.covered(bank(16), bank(14), 2_000);
    rig.start.on_caught_up(2_100);
    // The root went from 13 to 16 at once; 14 is on its chain.
    assert_eq!(rig.start.advance(), Some(16));
}

/// A start on a validator whose root is at or below L: nothing is above
/// L for it, the gap is complete, and L moves on with the first covered
/// bank above it.
#[test]
fn a_validator_root_below_l_leaves_l_until_the_chain_passes_it() {
    let mut rig = Rig::active();
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(rig.last(None, 7), last(0, false, End::Complete));
    assert_eq!(rig.start.gap(), Gap::Complete);
    // The validator replays 8, 9 and 10 again; they are below L.
    for slot in 8..=10 {
        rig.covered(bank(slot), bank(slot - 1), 2_000 + slot * 100);
    }
    rig.start.on_caught_up(4_000);
    assert_eq!(rig.start.advance(), None);
    assert_eq!(rig.l(), Some(L));
    rig.covered(bank(11), bank(10), 5_000);
    rig.start.on_caught_up(5_100);
    assert_eq!(rig.start.advance(), Some(11));
}

/// The gap is incomplete after `NOT_AVAILABLE`: no further request, L
/// stays, until a complete fill.
#[test]
fn not_available_makes_the_gap_incomplete_until_a_fill() {
    let mut rig = Rig::active();
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(
        rig.record(rig.id, None, REPLY_NOT_AVAILABLE, 500),
        last(0, false, End::NotAvailable)
    );
    assert_eq!(rig.start.gap(), Gap::Incomplete(Incomplete::NotAvailable));
    assert_eq!(rig.ask(), None);
    rig.covered(bank(501), bank(500), 2_000);
    rig.start.on_caught_up(2_100);
    assert_eq!(rig.start.advance(), None, "L never passes the gap");
    assert_eq!(rig.l(), Some(L));
    // P begins above every bank that was announced.
    rig.frozen(bank(503), 2_200);
    rig.begin(501);
    assert_eq!(rig.p(), Some((503, 504)));
    assert_eq!(rig.ask(), None, "what came before P needs no answer");
    assert_eq!(rig.start.fill_complete(503), Fill::BelowS);
    assert_eq!(rig.start.gap(), Gap::Incomplete(Incomplete::NotAvailable));
    rig.covered(bank(504), bank(503), 3_000);
    rig.start.on_caught_up(3_100);
    assert_eq!(rig.start.advance(), None, "P moved, L did not");
    assert_eq!(rig.l(), Some(L));
    assert_eq!(rig.start.fill_complete(504), Fill::Done);
    assert_eq!(rig.l(), Some(504));
    assert_eq!(rig.start.gap(), Gap::Complete);
    rig.covered(bank(505), bank(504), 4_000);
    rig.start.on_caught_up(4_100);
    assert_eq!(rig.start.advance(), Some(505));
}

/// Without L, and with the mark "entries missing", the gap is incomplete
/// whatever the validator would answer: it is not even asked.
#[test]
fn no_l_and_the_mark_are_incomplete_without_a_request() {
    for (l, mark, why) in [
        (None, false, Incomplete::NoStart),
        (Some(L), true, Incomplete::EntriesMissing),
        (None, true, Incomplete::EntriesMissing),
    ] {
        let mut rig = Rig::with(l, mark);
        assert_eq!(rig.start.gap(), Gap::Incomplete(why));
        assert_eq!(rig.start.fill_complete(50), Fill::NotReached);
        assert_eq!(rig.ask_banks(), None, "no subscription is active");
        rig.start.on_subscribe_sent(1);
        rig.start.on_subscription_active(1, ACTIVE);
        assert_eq!(rig.ask(), None);
        rig.covered(bank(11), BASE, 2_000);
        rig.start.on_caught_up(2_100);
        assert_eq!(rig.start.advance(), None);
        assert_eq!(rig.l(), l);
        assert_eq!(rig.start.gap(), Gap::Incomplete(why));
        assert_eq!(rig.start.counters().asked_from, 0);
        // The fill sets L; from there the feed carries it.
        rig.begin(11);
        rig.covered(bank(12), bank(11), 3_000);
        rig.start.on_caught_up(3_100);
        assert_eq!(rig.start.advance(), None);
        assert_eq!(rig.l(), l);
        assert_eq!(rig.start.fill_complete(12), Fill::Done);
        assert_eq!(rig.start.gap(), Gap::Complete);
        assert_eq!(rig.l(), Some(12));
        rig.covered(bank(13), bank(12), 4_000);
        rig.start.on_caught_up(4_100);
        assert_eq!(rig.start.advance(), Some(13));
    }
}

/// An activation of another version than the one sent last does not
/// count, and a new subscription voids the coverage of the old one.
#[test]
fn only_the_activation_of_the_version_sent_last_counts() {
    let mut rig = Rig::with(Some(L), false);
    rig.start.on_subscribe_sent(2);
    rig.start.on_subscription_active(1, ACTIVE);
    assert!(!rig.start.is_active());
    assert_eq!(rig.ask(), None);
    rig.start.on_subscription_active(2, ACTIVE);
    assert!(rig.start.is_active());
    rig.nothing_above_l();
    // A bank created under version 2, sealed after version 3 was sent.
    rig.created(bank(11), BASE, 2_000);
    rig.start.on_subscribe_sent(3);
    assert!(!rig.start.is_active());
    assert_eq!(rig.ask(), None);
    rig.start.on_subscription_active(3, 2_050);
    assert_eq!(rig.start.gap(), Gap::Pending);
    rig.frozen(bank(11), 2_100);
    rig.rooted(bank(11), 2_200);
    rig.start.on_caught_up(2_300);
    assert_eq!(rig.start.advance(), None, "11 was created before version 3");
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_ROOTED)), 11),
        last(11, true, End::Complete)
    );
    assert_eq!(rig.start.advance(), Some(11));
}

/// `ABORTED` is asked again; the third in a row makes the gap incomplete.
/// A whole reply in between starts the count again.
#[test]
fn three_aborted_replies_in_a_row_make_the_gap_incomplete() {
    let mut rig = Rig::active();
    for _ in 0..MAX_ABORTED - 1 {
        assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
        assert_eq!(rig.more(bank(11), CHANGED_ROOTED), record(11, true));
        assert_eq!(
            rig.record(rig.id, None, REPLY_ABORTED, 11),
            last(0, false, End::Aborted)
        );
        assert_eq!(rig.start.gap(), Gap::Pending);
        assert_eq!(rig.start.counters().answered, 0, "nothing of it counts");
    }
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(rig.last(None, L), last(0, false, End::Complete));
    assert_eq!(rig.start.gap(), Gap::Complete);
    // Three in a row, here of a request by id.
    rig.frozen(bank(11), 2_000);
    for round in 1..=MAX_ABORTED {
        assert_eq!(
            rig.ask(),
            Some(ChangedScope::Bank {
                slot: 11,
                bank_id: 111
            })
        );
        assert_eq!(
            rig.record(rig.id, None, REPLY_ABORTED, L),
            last(0, false, End::Aborted)
        );
        let gap = rig.start.gap();
        if round < MAX_ABORTED {
            assert_eq!(gap, Gap::Pending);
        } else {
            assert_eq!(gap, Gap::Incomplete(Incomplete::Aborted));
        }
    }
    assert_eq!(rig.ask(), None);
    assert_eq!(rig.start.counters().aborted, u64::from(MAX_ABORTED) + 2);
}

/// A `LOSS` on the reply ring while a reply is open has the meaning of
/// `ABORTED` (the records of a reply carry no index): the reply is given
/// up, what it named does not count, its last record is not the end of
/// anything, L does not move on it, and the request is made again.
#[test]
fn a_loss_on_the_reply_ring_during_a_reply_leaves_the_gap_open() {
    for scope in [LossScope::Replies, LossScope::AccountsAndReplies] {
        let mut rig = Rig::active();
        rig.parents(&[(bank(11), BASE), (bank(12), bank(11))]);
        assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
        assert_eq!(rig.more(bank(11), CHANGED_ROOTED), record(11, true));
        // A record that named 12 is lost here.
        rig.start.on_loss(scope, 1_500);
        assert_eq!(rig.last(None, 12), Reply::Foreign);
        assert_eq!(rig.start.gap(), Gap::Pending, "the gap is not complete");
        assert_eq!(rig.start.counters().complete, 0);
        assert_eq!(rig.start.counters().answered, 0);
        assert_eq!(rig.start.counters().reply_losses, 1);
        // 12 is rooted, and a covered bank after it: L must not pass 12.
        rig.covered(bank(13), bank(12), 2_000);
        rig.start.on_caught_up(2_100);
        assert_eq!(rig.start.advance(), None);
        assert_eq!(rig.l(), Some(L));
        // Asked again, under a new id; this time whole.
        let before = rig.id;
        assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
        assert_eq!(rig.id, before + 1);
        assert_eq!(rig.more(bank(11), CHANGED_ROOTED), record(11, true));
        assert_eq!(
            rig.last(Some((bank(12), CHANGED_ROOTED)), 12),
            last(12, true, End::Complete)
        );
        assert_eq!(rig.start.gap(), Gap::Complete);
        assert_eq!(rig.start.advance(), Some(13));
        // It does not count toward the three: two more do not end it.
        for _ in 0..2 {
            rig.frozen(bank(20), 3_000);
            assert_eq!(
                rig.ask(),
                Some(ChangedScope::Bank {
                    slot: 20,
                    bank_id: 120
                })
            );
            rig.start.on_loss(LossScope::Replies, 3_100);
            assert_eq!(rig.start.gap(), Gap::Pending);
        }
        assert_eq!(rig.start.counters().reply_losses, 3);
        assert_eq!(rig.start.counters().aborted, 0);
        // Without an open reply such a loss changes nothing here.
        assert_eq!(
            rig.ask(),
            Some(ChangedScope::Bank {
                slot: 20,
                bank_id: 120
            })
        );
        assert_eq!(
            rig.last(Some((bank(20), FROZEN)), 13),
            last(20, true, End::Complete)
        );
        rig.start.on_loss(LossScope::Replies, 3_200);
        assert_eq!(rig.start.counters().reply_losses, 3);
        assert_eq!(rig.start.gap(), Gap::Complete);
    }
}

/// A bank that had to be asked for by id and is gone makes the gap
/// incomplete, unless the feed said that it is dead or discarded, or a
/// root left it behind.
#[test]
fn a_bank_that_is_gone_makes_the_gap_incomplete_unless_the_feed_dropped_it() {
    // Gone while tracked.
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.frozen(bank(11), 2_000);
    assert_eq!(
        rig.ask(),
        Some(ChangedScope::Bank {
            slot: 11,
            bank_id: 111
        })
    );
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_GONE)), L),
        last(11, false, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Incomplete(Incomplete::BankGone));

    // Dead by the feed before the reply: it no longer matters.
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.frozen(bank(11), 2_000);
    assert_eq!(
        rig.ask(),
        Some(ChangedScope::Bank {
            slot: 11,
            bank_id: 111
        })
    );
    rig.event(BankEventKind::Dead, bank(11), (0, 0), 2_050);
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_GONE)), L),
        last(11, false, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Complete);

    // Named as discarded by the validator.
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.frozen(bank(11), 2_000);
    assert_eq!(
        rig.ask(),
        Some(ChangedScope::Bank {
            slot: 11,
            bank_id: 111
        })
    );
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_DISCARDED)), L),
        last(11, false, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Complete);

    // Named as not frozen, then left behind by a root on another fork:
    // never asked for, and the gap closes.
    let mut rig = Rig::active();
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_NOT_FROZEN)), L),
        last(11, false, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Pending);
    rig.covered(bank(12), BASE, 2_000);
    assert_eq!(rig.start.gap(), Gap::Complete);
    rig.start.on_caught_up(2_100);
    assert_eq!(rig.start.advance(), Some(12));
    assert_eq!(rig.ask(), None);
}

/// A request without a whole reply is made again after the timeout, and
/// one that could not be sent after a short wait. A session without the
/// request makes the gap incomplete.
#[test]
fn requests_are_made_again_after_a_timeout_and_end_without_the_request() {
    let mut rig = Rig::active();
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(rig.more(bank(11), CHANGED_ROOTED), record(11, true));
    rig.now += REPLY_TIMEOUT_NS - RETRY_NS - 1;
    assert_eq!(rig.ask(), None, "one nanosecond before the timeout");
    assert_eq!(rig.start.counters().timeouts, 0);
    assert_eq!(rig.ask(), None, "given up; the next one waits a little");
    assert_eq!(rig.start.counters().timeouts, 1);
    let old = rig.id;
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    // The late end of the old reply is not the end of the new one.
    assert_eq!(rig.record(old, None, 0, 11), Reply::Foreign);
    assert_eq!(rig.start.gap(), Gap::Pending);
    assert_eq!(rig.last(None, L), last(0, false, End::Complete));
    assert_eq!(rig.start.gap(), Gap::Complete);

    // Refused for now (the ring was full): again after a short wait.
    rig.frozen(bank(11), 2_000);
    let scope = ChangedScope::Bank {
        slot: 11,
        bank_id: 111,
    };
    rig.now += RETRY_NS;
    assert_eq!(rig.start.poll(rig.now), Some(scope));
    rig.start.not_sent(scope, false, rig.now);
    assert_eq!(rig.start.poll(rig.now), None);
    assert_eq!(rig.start.poll(rig.now + RETRY_NS - 1), None);
    assert_eq!(rig.start.poll(rig.now + RETRY_NS), Some(scope));
    // The session has no such request.
    rig.start.not_sent(scope, true, rig.now);
    assert_eq!(rig.start.gap(), Gap::Incomplete(Incomplete::NoRequest));
    assert_eq!(rig.ask(), None);
}

// ---- No bank is lost without a word (ruling for C) ---------------------
//
// A bank that needs an answer leaves the queue of banks to ask for by id
// only for its request, and comes back unless the reply ends whole. A
// queue that is full makes the gap incomplete.

fn by_id(slot: u64) -> ChangedScope {
    ChangedScope::Bank {
        slot,
        bank_id: 100 + slot,
    }
}

/// `count` banks from slot 11 up that the feed does not cover, each with
/// its `frozen` event: each needs an answer and is queued.
fn freeze_uncovered(rig: &mut Rig, count: u64) {
    for slot in 11..11 + count {
        rig.frozen(bank(slot), 2_000 + slot);
    }
}

/// Path: the queue is full. It does not grow, the bank is not dropped
/// without a word: the gap is incomplete and L does not move.
#[test]
fn a_full_queue_of_banks_to_ask_for_makes_the_gap_incomplete() {
    let max = u64::try_from(MAX_BY_ID).unwrap();
    let mut rig = Rig::active();
    rig.nothing_above_l();
    freeze_uncovered(&mut rig, max);
    assert_eq!(rig.start.gap(), Gap::Pending, "exactly full is not over");
    rig.frozen(bank(11 + max), 9_000);
    assert_eq!(rig.start.gap(), Gap::Incomplete(Incomplete::Bound));
    assert_eq!(rig.ask(), None);
    rig.start.on_caught_up(10_000);
    assert_eq!(rig.start.advance(), None);
    assert_eq!(rig.l(), Some(L));
}

/// A bank is in the queue once, whatever asks for it again: here a reply
/// from L names it as not frozen, more often than the queue has places,
/// while its `frozen` event is here. The queue does not fill, and one
/// request by id answers it.
#[test]
fn a_bank_is_queued_once_however_often_it_is_named() {
    let mut rig = Rig::active();
    rig.frozen(bank(11), 2_000);
    for round in 0..=MAX_BY_ID {
        assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)), "{round}");
        assert_eq!(
            rig.last(Some((bank(11), CHANGED_NOT_FROZEN)), L),
            last(11, false, End::Complete)
        );
        assert_eq!(rig.start.gap(), Gap::Pending, "{round}");
        // The request from L is due again.
        rig.start.on_loss(LossScope::Accounts, 1_500);
    }
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(L)));
    assert_eq!(rig.last(None, L), last(0, false, End::Complete));
    assert_eq!(rig.ask(), Some(by_id(11)));
    assert_eq!(
        rig.last(Some((bank(11), FROZEN)), L),
        last(11, true, End::Complete)
    );
    assert_eq!(rig.ask(), None, "asked for once");
    assert_eq!(rig.start.counters().asked_by_id, 1);
    assert_eq!(rig.start.gap(), Gap::Complete);
}

/// Paths: a request by id that is refused, that times out, whose reply
/// ends as `ABORTED`, is cut by a `LOSS` on the reply ring or names the
/// bank as not frozen again. Each time the bank is asked for again before
/// any other, and is asked for once more only.
#[test]
fn a_request_by_id_without_a_whole_reply_is_made_again() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    freeze_uncovered(&mut rig, 2);
    // Refused for now.
    rig.now += RETRY_NS;
    assert_eq!(rig.start.poll(rig.now), Some(by_id(11)));
    rig.start.not_sent(by_id(11), false, rig.now);
    // No whole reply in time.
    assert_eq!(rig.ask(), Some(by_id(11)));
    rig.now += REPLY_TIMEOUT_NS - RETRY_NS;
    assert_eq!(rig.ask(), None);
    assert_eq!(rig.start.counters().timeouts, 1);
    // `ABORTED`.
    assert_eq!(rig.ask(), Some(by_id(11)));
    assert_eq!(
        rig.record(rig.id, None, REPLY_ABORTED, L),
        last(0, false, End::Aborted)
    );
    // Cut by a loss on the reply ring.
    assert_eq!(rig.ask(), Some(by_id(11)));
    rig.start.on_loss(LossScope::Replies, 5_000);
    // Named as not frozen again.
    assert_eq!(rig.ask(), Some(by_id(11)));
    assert_eq!(
        rig.last(Some((bank(11), CHANGED_NOT_FROZEN)), L),
        last(11, false, End::Complete)
    );
    assert_eq!(rig.start.gap(), Gap::Pending);
    // Answered; then the other bank, and nothing after it.
    assert_eq!(
        rig.ask(),
        Some(by_id(12)),
        "the bank named again went to the back"
    );
    assert_eq!(
        rig.last(Some((bank(12), FROZEN)), L),
        last(12, true, End::Complete)
    );
    assert_eq!(rig.ask(), Some(by_id(11)));
    assert_eq!(
        rig.last(Some((bank(11), FROZEN)), L),
        last(11, true, End::Complete)
    );
    assert_eq!(rig.ask(), None);
    assert_eq!(rig.start.gap(), Gap::Complete);
    assert_eq!(rig.start.counters().asked_by_id, 6);
}

/// Path: a request is made again while the queue is full. The bank goes
/// back to the front all the same: it is not lost for want of room, and
/// the gap is not incomplete for it.
#[test]
fn a_request_made_again_finds_room_in_a_full_queue() {
    let max = u64::try_from(MAX_BY_ID).unwrap();
    let mut rig = Rig::active();
    rig.nothing_above_l();
    freeze_uncovered(&mut rig, max);
    assert_eq!(rig.ask(), Some(by_id(11)));
    // The place it left is taken while its request is out.
    rig.frozen(bank(11 + max), 9_000);
    assert_eq!(rig.start.gap(), Gap::Pending);
    assert_eq!(
        rig.record(rig.id, None, REPLY_ABORTED, L),
        last(0, false, End::Aborted)
    );
    assert_eq!(rig.start.gap(), Gap::Pending);
    assert_eq!(rig.ask(), Some(by_id(11)), "first again");
    assert_eq!(
        rig.last(Some((bank(11), FROZEN)), L),
        last(11, true, End::Complete)
    );
    // Every other one is still there, each once.
    for slot in 12..=11 + max {
        assert_eq!(rig.ask(), Some(by_id(slot)));
        assert_eq!(
            rig.last(Some((bank(slot), FROZEN)), L),
            last(slot, true, End::Complete)
        );
    }
    assert_eq!(rig.ask(), None);
    assert_eq!(rig.start.gap(), Gap::Complete);
}

/// A bank whose request is out and that something else wants asked for
/// (here: sealed as not clean) is still asked for once.
#[test]
fn a_bank_whose_request_is_out_is_asked_for_once() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.frozen(bank(11), 2_000);
    assert_eq!(rig.ask(), Some(by_id(11)));
    // Sealed, not covered: wants an answer, which is on its way.
    rig.start.on_caught_up(3_000);
    assert_eq!(rig.start.counters().sealed_unclean, 1);
    assert_eq!(
        rig.last(Some((bank(11), FROZEN)), L),
        last(11, true, End::Complete)
    );
    assert_eq!(rig.ask(), None);
    assert_eq!(rig.start.counters().asked_by_id, 1);
    assert_eq!(rig.start.gap(), Gap::Complete);
}

/// A bank is sealed only by a "caught up" record whose T is later than
/// the bank's `frozen` event. A sweep that began before the bank was
/// frozen says nothing about its records: a loss among them may still be
/// on its way, and here it is.
#[test]
fn a_caught_up_record_from_before_the_frozen_event_seals_nothing() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    rig.created(bank(11), BASE, 1_500);
    rig.frozen(bank(11), 2_000);
    // The sweep began at 1,990, before the bank was frozen.
    rig.start.on_caught_up(1_990);
    let counters = rig.start.counters();
    assert_eq!((counters.sealed_clean, counters.sealed_unclean), (0, 0));
    // A loss of account writes of that time is delivered only now.
    rig.start.on_loss(LossScope::Accounts, 1_800);
    rig.rooted(bank(11), 2_100);
    rig.start.on_caught_up(2_500);
    let counters = rig.start.counters();
    assert_eq!((counters.sealed_clean, counters.sealed_unclean), (0, 1));
    assert_eq!(rig.start.advance(), None, "L does not pass the bank");
    assert_eq!(rig.l(), Some(L));
}

/// Test of a feed at high load, adapted. Every
/// bank is covered, no record is lost, the gap is closed. The first version
/// had no "caught up" record in 10,000 banks and asked that the set stays
/// whole. The runner makes the record on a busy feed too now, so here one
/// comes every 100 banks: the set stays whole and L follows.
#[test]
fn review_c_a_busy_feed_does_not_make_the_set_incomplete() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    let mut parent = BASE;
    for slot in L + 1..L + 10_000 {
        rig.covered(bank(slot), parent, ACTIVE + slot * 100);
        parent = bank(slot);
        if slot % 100 == 0 {
            rig.start.on_caught_up(ACTIVE + slot * 100 + 99);
            assert_eq!(rig.start.advance(), Some(slot));
        }
        assert_eq!(rig.start.gap(), Gap::Complete, "slot {slot}");
    }
}

/// The other half of it: without any "caught up" record L cannot move, and
/// at the bound the set is reported incomplete. L stays where it was, also
/// when the record comes at last.
#[test]
fn banks_without_a_caught_up_record_end_at_the_bound_with_l_kept() {
    let max = u64::try_from(MAX_BANKS).unwrap();
    let mut rig = Rig::active();
    rig.nothing_above_l();
    let mut parent = BASE;
    for slot in L + 1..=L + max {
        rig.covered(bank(slot), parent, ACTIVE + slot * 100);
        parent = bank(slot);
    }
    assert_eq!(rig.start.gap(), Gap::Complete, "exactly full is not over");
    let slot = L + max + 1;
    rig.covered(bank(slot), parent, ACTIVE + slot * 100);
    assert_eq!(rig.start.gap(), Gap::Incomplete(Incomplete::Bound));
    assert_eq!(rig.start.advance(), None);
    rig.start.on_caught_up(ACTIVE + slot * 100 + 50);
    assert_eq!(rig.start.advance(), None);
    assert_eq!(rig.l(), Some(L));
    // The same session gets its whole set back with a fill.
    rig.begin(slot);
    assert_eq!(rig.p(), Some((slot, slot + 1)));
    rig.covered(bank(slot + 1), bank(slot), ACTIVE + (slot + 1) * 100);
    rig.start.on_caught_up(ACTIVE + (slot + 1) * 100 + 50);
    assert_eq!(rig.start.advance(), None);
    assert_eq!(rig.start.fill_complete(slot + 1), Fill::Done);
    assert_eq!(rig.l(), Some(slot + 1));
    assert_eq!(rig.start.gap(), Gap::Complete);
}

/// Forks that freeze and are dropped while no "caught up" record comes:
/// the list of banks to be sealed stays at its bound, and a bank that is
/// still needed is not among those that go.
#[test]
fn the_list_of_banks_to_seal_is_bounded_and_keeps_those_that_are_tracked() {
    let mut rig = Rig::active();
    rig.nothing_above_l();
    let kept = bank(11);
    rig.created(kept, BASE, ACTIVE + 1);
    rig.frozen(kept, ACTIVE + 2);
    for n in 0..5 * u64::try_from(MAX_BANKS).unwrap() {
        let fork = (12, 1_000_000 + n);
        rig.created(fork, kept, ACTIVE + 3 + n);
        rig.frozen(fork, ACTIVE + 4 + n);
        rig.event(BankEventKind::Discarded, fork, kept, ACTIVE + 5 + n);
        assert!(rig.start.unsealed() <= MAX_UNSEALED);
    }
    assert_eq!(rig.start.gap(), Gap::Complete);
    rig.rooted(kept, ACTIVE + 1_000_000);
    rig.start.on_caught_up(ACTIVE + 2_000_000);
    assert_eq!(rig.start.unsealed(), 0);
    assert_eq!(rig.start.advance(), Some(11), "its bank was still listed");
}

/// Random order of the records of a chain with forks, losses and
/// truncated commits. L must never pass a bank that is neither answered nor
/// free of loss.
#[test]
fn review_c_random_records_never_move_l_over_a_bad_bank() {
    struct X(u64);
    impl X {
        fn n(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 9) % n
        }
    }
    #[derive(Clone, Debug)]
    struct B {
        id: (u64, u64),
        parent: (u64, u64),
        covered: bool,
        frozen: bool,
        rooted: bool,
        fork: bool,
        bad: bool,
        answered: bool,
        fd: bool,
    }
    let (mut advances, mut bad_seen, mut closed, mut incomplete) = (0u64, 0u64, 0u64, 0u64);
    for seed in 1..4000u64 {
        let mut x = X(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut rig = Rig::with(Some(L), false);
        rig.start.on_subscribe_sent(1);
        let mut ns = 10u64; // before ACTIVE: not covered
        let mut active = false;
        let mut banks: Vec<B> = Vec::new();
        let mut tip = BASE;
        let mut slot = L;
        let mut root = L;
        // Losses the validator made that the runner has not delivered yet.
        let mut pending_loss = false;
        let mut open: Option<(u64, ChangedScope)> = None;
        for _ in 0..300 {
            ns += 1;
            match x.n(14) {
                0..=2 => {
                    slot += 1 + x.n(8) / 7;
                    let fork = x.n(6) == 0;
                    let b = B {
                        id: (slot, 100 + slot),
                        parent: tip,
                        covered: active,
                        frozen: false,
                        rooted: false,
                        fork,
                        bad: false,
                        answered: false,
                        fd: false,
                    };
                    // An uncovered bank may come without its event.
                    if active || x.n(3) > 0 {
                        rig.created(b.id, b.parent, ns);
                    }
                    if !fork {
                        tip = b.id;
                    }
                    banks.push(b);
                }
                3 if !active && banks.len() > 2 => {
                    ns = ns.max(ACTIVE) + 1;
                    rig.start.on_subscription_active(1, ns);
                    ns += 1;
                    active = true;
                }
                4 | 5 => {
                    if let Some(i) = banks.iter().position(|b| !b.frozen) {
                        let parent_ok = banks
                            .iter()
                            .find(|b| b.id == banks[i].parent)
                            .is_none_or(|p| p.frozen);
                        if parent_ok {
                            banks[i].frozen = true;
                            rig.frozen(banks[i].id, ns);
                            banks[i].fd = true;
                        }
                    }
                }
                6 | 7 => {
                    if let Some(i) = banks
                        .iter()
                        .position(|b| !b.rooted && !b.fork && b.id.0 > root)
                        && banks[i].frozen
                    {
                        banks[i].rooted = true;
                        root = banks[i].id.0;
                        rig.rooted(banks[i].id, ns);
                    }
                }
                8 if x.n(4) == 0 => {
                    // A record of some bank that is not frozen is lost now.
                    let live: Vec<usize> = (0..banks.len()).filter(|i| !banks[*i].frozen).collect();
                    if !live.is_empty() {
                        let i = live[x.n(live.len() as u64) as usize];
                        banks[i].bad = true;
                        banks[i].answered = false;
                        pending_loss = true;
                        bad_seen += 1;
                    }
                }
                9 if x.n(6) == 0 => {
                    if let Some(i) = banks.iter().position(|b| !b.frozen) {
                        banks[i].bad = true;
                        rig.truncated_commit(banks[i].id, ns);
                        bad_seen += 1;
                    }
                }
                10 => {
                    if pending_loss {
                        rig.start.on_loss(LossScope::Accounts, ns);
                        pending_loss = false;
                    }
                }
                11 => {
                    // An empty sweep: losses are delivered before it.
                    if pending_loss {
                        rig.start.on_loss(LossScope::Accounts, ns);
                        pending_loss = false;
                        ns += 1;
                    }
                    rig.start.on_caught_up(ns);
                }
                12 => {
                    if open.is_none()
                        && active
                        && let Some(scope) = rig.ask()
                    {
                        open = Some((rig.id, scope));
                    }
                }
                _ => {
                    if let Some((id, scope)) = open.take() {
                        if x.n(8) == 0 {
                            rig.start.on_loss(LossScope::Replies, ns);
                            continue;
                        }
                        let named: Vec<usize> = (0..banks.len())
                            .filter(|i| {
                                let b = &banks[*i];
                                let dropped = b.fork && b.id.0 <= root;
                                match scope {
                                    ChangedScope::FromSlot(f) => b.id.0 > f && !dropped,
                                    ChangedScope::Bank { bank_id, .. } => b.id.1 == bank_id,
                                }
                            })
                            .collect();
                        let n = named.len();
                        for (k, i) in named.iter().enumerate() {
                            let b = &banks[*i];
                            let flags = if b.fork && b.id.0 <= root {
                                CHANGED_GONE
                            } else if !b.frozen {
                                CHANGED_NOT_FROZEN
                            } else if b.rooted {
                                CHANGED_ROOTED
                            } else {
                                FROZEN
                            };
                            rig.record(
                                id,
                                Some((b.id, flags)),
                                if k + 1 == n { 0 } else { REPLY_MORE },
                                root,
                            );
                        }
                        if n == 0 {
                            rig.record(id, None, 0, root);
                        }
                        for i in named {
                            if banks[i].frozen {
                                banks[i].answered = true;
                            }
                        }
                    }
                }
            }
            let before = rig.l().unwrap();
            if let Some(l) = rig.start.advance() {
                advances += 1;
                for b in banks
                    .iter()
                    .filter(|b| !b.fork && b.id.0 > before && b.id.0 <= l)
                {
                    assert!(
                        b.rooted && (b.answered || (b.covered && !b.bad)),
                        "seed {seed}: L {before}->{l} over {b:?}"
                    );
                }
                assert!(l <= root);
            }
        }
        match rig.start.gap() {
            Gap::Complete => closed += 1,
            Gap::Incomplete(_) => incomplete += 1,
            Gap::Pending => {}
        }
    }
    println!(
        "REVIEW random: advances {advances}, bad banks {bad_seen}, closed {closed}, incomplete \
         {incomplete}"
    );
    assert!(advances > 1000 && bad_seen > 1000);
}

// The provisional slot P (design part D).

/// Rule: P begins only with a whole answer to a `GetBanks` that was asked for
/// after the activation and after the last loss, of whatever kind but metrics.
#[test]
fn p_begins_with_an_answer_asked_after_the_activation_and_the_last_loss() {
    let mut rig = Rig::with(None, false);
    rig.start.on_subscribe_sent(1);
    assert!(!rig.start.needs_banks(rig.now), "not before the activation");
    rig.start.banks_sent(7, rig.now);
    rig.start.on_subscription_active(1, ACTIVE);
    rig.banks_reply(7, 0, 10, &[]);
    assert_eq!(rig.p(), None, "asked before the activation");

    for scope in [
        LossScope::Accounts,
        LossScope::Topology,
        LossScope::Replies,
        LossScope::AccountsAndReplies,
        LossScope::TopologyAndAccounts,
    ] {
        let id = rig.ask_banks().unwrap();
        assert_eq!(rig.ask_banks(), None, "one at a time");
        rig.start.on_loss(scope, 2_000);
        rig.banks_reply(id, 0, 10, &[]);
        assert_eq!(rig.p(), None, "{scope:?} after it was asked");
    }

    // Not with an aborted one, one of another query or a part of one.
    let id = rig.ask_banks().unwrap();
    rig.banks_reply(id, REPLY_ABORTED, 10, &[]);
    assert_eq!(rig.p(), None, "aborted");
    let id = rig.ask_banks().unwrap();
    rig.banks_reply(id - 1, 0, 10, &[]);
    assert_eq!(rig.p(), None, "another query");
    rig.start.on_loss(LossScope::Metrics, 2_100);
    rig.banks_reply(id, REPLY_MORE, 10, &[(bank(11), BASE)]);
    assert_eq!(rig.p(), None, "more to come");
    rig.banks_reply(id, 0, 10, &[(bank(12), bank(11))]);
    assert_eq!(rig.p(), Some((12, 13)));
    assert_eq!(rig.ask_banks(), None, "it has begun");
}

/// Path: no answer comes. It is asked again after the timeout.
#[test]
fn the_banks_for_p_are_asked_for_again_without_an_answer() {
    let mut rig = Rig::without_l();
    let late = rig.ask_banks().unwrap();
    rig.now += REPLY_TIMEOUT_NS;
    let id = rig.ask_banks().unwrap();
    assert_eq!(rig.start.counters().timeouts, 1);
    rig.banks_reply(late, 0, 10, &[]);
    assert_eq!(rig.p(), None);
    rig.banks_reply(id, 0, 10, &[]);
    assert_eq!(rig.p(), Some((10, 11)));

    let mut rig = Rig::without_l();
    rig.now += RETRY_NS;
    assert!(rig.start.needs_banks(rig.now));
    rig.start.banks_not_sent(rig.now);
    assert!(!rig.start.needs_banks(rig.now), "refused: not at once");
    assert!(rig.ask_banks().is_some());
}

/// Rule: S is above every bank announced so far, on a fork that was dropped
/// as well, and above every bank of the answer, whose `created` events may
/// have been lost.
#[test]
fn s_is_above_every_bank_announced_and_every_bank_of_the_answer() {
    let mut rig = Rig::without_l();
    rig.created(bank(20), BASE, 2_000);
    rig.event(BankEventKind::Dead, bank(20), BASE, 2_010);
    rig.begin(10);
    assert_eq!(rig.p(), Some((20, 21)), "a bank that is dead");

    let mut rig = Rig::without_l();
    rig.created(bank(11), BASE, 2_000);
    let id = rig.ask_banks().unwrap();
    rig.banks_reply(id, 0, 10, &[(bank(11), BASE), (bank(30), bank(11))]);
    assert_eq!(rig.p(), Some((30, 31)), "a bank of the answer alone");

    let mut rig = Rig::without_l();
    rig.truncated_commit(bank(25), 2_000);
    rig.begin(10);
    assert_eq!(rig.p(), Some((25, 26)), "a bank that a record names");
}

/// Path: banks below S go on and are rooted. They need no answer, whatever
/// they lost: the archive has them. P stays until a bank above them is there.
#[test]
fn banks_below_s_need_no_answer_and_p_waits_for_the_first_above() {
    let mut rig = Rig::without_l();
    rig.created(bank(11), BASE, 2_000);
    rig.created(bank(12), bank(11), 2_100);
    rig.begin(10);
    assert_eq!(rig.p(), Some((12, 13)));
    rig.truncated_commit(bank(12), 2_200);
    for slot in [11, 12] {
        rig.frozen(bank(slot), 2_300 + slot);
        rig.rooted(bank(slot), 2_400 + slot);
    }
    // One that nothing named before.
    rig.frozen(bank(9), 2_500);
    rig.start.on_caught_up(2_600);
    assert_eq!(rig.ask(), None, "for the cut list, or by id");
    assert_eq!(rig.start.advance(), None);
    assert_eq!(rig.p(), Some((12, 13)));
    // A skipped slot: 14 is the first bank above.
    rig.covered(bank(14), bank(12), 3_000);
    assert_eq!(rig.start.advance(), None);
    assert_eq!(rig.p(), Some((12, 13)), "not sealed yet");
    rig.start.on_caught_up(3_100);
    assert_eq!(rig.start.advance(), None);
    assert_eq!(rig.p(), Some((14, 13)));
}

/// Rule: P moves by the rules for L: not past a bank with a loss before it is
/// answered, a held key or the limit of the module. It is asked for from P.
#[test]
fn p_moves_by_the_rules_for_l() {
    let mut rig = Rig::without_l();
    rig.begin(10);
    rig.covered(bank(11), BASE, 2_000);
    rig.start.on_loss(LossScope::Accounts, 2_030);
    rig.start.on_caught_up(2_100);
    assert_eq!(rig.start.advance(), None);
    assert_eq!(rig.p(), Some((10, 11)), "a loss in 11");
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(10)));
    rig.last(Some((bank(11), CHANGED_ROOTED)), 11);
    rig.start.advance();
    assert_eq!(rig.p(), Some((11, 11)), "answered");

    rig.covered(bank(12), bank(11), 3_000);
    rig.covered(bank(13), bank(12), 4_000);
    rig.start.on_caught_up(4_100);
    rig.start.hold(&[1; 32], 13);
    rig.start.advance_to(11);
    assert_eq!(rig.p(), Some((11, 11)), "the limit of the module");
    rig.start.advance();
    assert_eq!(rig.p(), Some((12, 11)), "a held key of 13");
    rig.start.release(&[1; 32]);
    rig.start.advance();
    assert_eq!(rig.p(), Some((13, 11)));
    assert_eq!(rig.l(), None);
    assert_eq!(rig.start.counters().advances, 0, "L never moved");
    assert_eq!(rig.start.gap(), Gap::Incomplete(Incomplete::NoStart));
}

/// Rule: a fill counts when its slot is at least S and P has reached it, and
/// only then anything changes.
#[test]
fn a_fill_counts_from_s_on_and_once_p_has_reached_it() {
    let mut rig = Rig::without_l();
    let before = rig.seen();
    assert_eq!(rig.start.fill_complete(50), Fill::NotReached, "no P yet");
    assert_eq!(rig.seen(), before);
    rig.begin(10);
    for slot in 11..=13 {
        rig.covered(bank(slot), bank(slot - 1), 1_000 + slot * 100);
    }
    rig.start.on_caught_up(2_350);
    rig.start.advance();
    assert_eq!(rig.p(), Some((13, 11)));
    let before = rig.seen();
    assert_eq!(rig.start.fill_complete(10), Fill::BelowS);
    assert_eq!(rig.start.fill_complete(14), Fill::NotReached);
    assert_eq!(rig.seen(), before);

    // A loss that is not answered yet is still asked for, now from L.
    rig.created(bank(14), bank(13), 3_000);
    rig.start.on_loss(LossScope::Accounts, 3_010);
    assert_eq!(rig.start.fill_complete(12), Fill::Done);
    assert_eq!((rig.l(), rig.p()), (Some(13), None), "P, not the archive");
    assert_eq!(rig.start.gap(), Gap::Pending);
    rig.frozen(bank(14), 3_020);
    rig.rooted(bank(14), 3_030);
    rig.start.on_caught_up(3_100);
    assert_eq!(rig.start.advance(), None, "14 had a loss");
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(13)));
    rig.last(Some((bank(14), CHANGED_ROOTED)), 14);
    assert_eq!(rig.start.gap(), Gap::Complete);
    assert_eq!(rig.start.advance(), Some(14));
    let before = rig.seen();
    assert_eq!(rig.start.fill_complete(12), Fill::Done, "nothing to fill");
    assert_eq!(rig.seen(), before);
}

/// Rule: where the gap above P cannot be closed P is given up, and begins
/// again above every bank of then. A fill that was good for the old S is not
/// for the new one.
#[test]
fn p_begins_again_at_a_higher_s_when_its_gap_cannot_be_closed() {
    fn unavailable(rig: &mut Rig) {
        rig.start.on_loss(LossScope::Accounts, 3_000);
        assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(12)));
        rig.record(rig.id, None, REPLY_NOT_AVAILABLE, 500);
    }
    fn aborted(rig: &mut Rig) {
        rig.start.on_loss(LossScope::Accounts, 3_000);
        for _ in 0..MAX_ABORTED {
            assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(12)));
            rig.record(rig.id, None, REPLY_ABORTED, 500);
        }
    }
    fn gone(rig: &mut Rig) {
        rig.frozen(bank(13), 3_000);
        assert_eq!(rig.ask(), Some(by_id(13)));
        rig.record(rig.id, Some((bank(13), CHANGED_GONE)), 0, 500);
    }
    fn no_request(rig: &mut Rig) {
        rig.start.on_loss(LossScope::Accounts, 3_000);
        rig.now += RETRY_NS;
        let scope = rig.start.poll(rig.now).unwrap();
        rig.start.not_sent(scope, true, rig.now);
    }
    fn too_many_to_ask_for(rig: &mut Rig) {
        for slot in 13..14 + u64::try_from(MAX_BY_ID).unwrap() {
            rig.frozen(bank(slot), 2_000 + slot);
        }
    }
    fn too_many_banks(rig: &mut Rig) {
        for slot in 13..14 + u64::try_from(MAX_BANKS).unwrap() {
            rig.covered(bank(slot), bank(slot - 1), 2_000 + slot * 100);
        }
    }
    let ends: [fn(&mut Rig); 6] = [
        unavailable,
        aborted,
        gone,
        no_request,
        too_many_to_ask_for,
        too_many_banks,
    ];
    for (n, end) in ends.into_iter().enumerate() {
        let mut rig = Rig::without_l();
        rig.begin(10);
        for slot in 11..=12 {
            rig.covered(bank(slot), bank(slot - 1), 1_000 + slot * 100);
        }
        rig.start.on_caught_up(2_250);
        rig.start.advance();
        assert_eq!(rig.p(), Some((12, 11)), "{n}");
        end(&mut rig);
        assert_eq!(rig.p(), None, "{n}");
        assert_eq!(rig.start.gap(), Gap::Incomplete(Incomplete::NoStart));
        assert_eq!(rig.ask(), None, "{n}: no P to ask from");
        assert_eq!(rig.start.fill_complete(12), Fill::NotReached, "{n}");
        let id = rig.ask_banks().unwrap();
        // A bank that comes before the answer is not one too many.
        rig.created(bank(19_000), bank(18_999), 2_900_000);
        rig.banks_reply(id, 0, 20_000, &[]);
        assert_eq!(rig.p(), Some((20_000, 20_001)), "{n}");
        assert_eq!(rig.start.fill_complete(12), Fill::BelowS, "{n}");
        let counters = rig.start.counters();
        assert_eq!((counters.p_begun, counters.p_given_up), (2, 1), "{n}");
        // Nothing of before is in its way.
        assert_eq!(rig.ask(), None, "{n}");
        rig.covered(bank(20_001), bank(20_000), 3_000_000);
        rig.start.on_caught_up(3_000_100);
        rig.start.advance();
        assert_eq!(rig.start.fill_complete(20_001), Fill::Done, "{n}");
        assert_eq!(rig.l(), Some(20_001), "{n}");
    }
}

/// Path: the fill takes long. P follows the root over more banks than are
/// tracked at once, and the set is not given up.
#[test]
fn p_follows_the_root_for_as_long_as_a_fill_takes() {
    let mut rig = Rig::without_l();
    rig.begin(10);
    let last = 10 + 2 * u64::try_from(MAX_BANKS).unwrap();
    for slot in 11..=last {
        rig.covered(bank(slot), bank(slot - 1), ACTIVE + slot * 100);
        rig.start.on_caught_up(ACTIVE + slot * 100 + 50);
        assert_eq!(rig.start.advance(), None);
        assert_eq!(rig.p(), Some((slot, 11)));
    }
    assert_eq!(rig.start.fill_complete(2_000), Fill::Done);
    assert_eq!(rig.l(), Some(last));
}

/// Rule: no fill counts once an account could not be kept, and the reason in
/// the report is that one, whatever was the first.
#[test]
fn no_fill_counts_after_an_account_could_not_be_kept() {
    for l in [None, Some(L)] {
        let mut rig = Rig::with(l, l.is_some());
        rig.start.on_subscribe_sent(1);
        rig.start.on_subscription_active(1, ACTIVE);
        rig.begin(10);
        rig.covered(bank(11), BASE, 2_000);
        rig.start.on_caught_up(2_100);
        rig.start.advance();
        assert_eq!(rig.p(), Some((11, 11)));
        rig.start.on_entry_missing();
        assert_eq!(rig.start.gap(), Gap::Incomplete(Incomplete::NotKept));
        assert_eq!(rig.start.fill_complete(11), Fill::NotKept);
        assert_eq!((rig.l(), rig.p()), (l, None));
        assert_eq!(rig.ask_banks(), None, "nothing to begin for");
        rig.start.on_entry_missing();
        assert_eq!(rig.start.counters().p_given_up, 1);
    }
}

/// Path: the subscription is sent again while P runs. The banks of the time
/// between are asked for from P.
#[test]
fn p_goes_on_over_a_new_activation() {
    let mut rig = Rig::without_l();
    rig.begin(10);
    rig.start.on_subscribe_sent(2);
    rig.covered(bank(11), BASE, 2_000);
    rig.start.on_caught_up(2_100);
    rig.start.advance();
    assert_eq!(rig.p(), Some((10, 11)), "not covered");
    assert_eq!(rig.ask(), None, "not active");
    rig.start.on_subscription_active(2, 2_200);
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(10)));
    rig.last(Some((bank(11), CHANGED_ROOTED)), 11);
    rig.start.advance();
    assert_eq!(rig.p(), Some((11, 11)));
    assert_eq!(rig.start.fill_complete(11), Fill::Done);
}

/// Edge: a reply that names a non-rooted bank below S does not abort the rest
/// of the reply in `complete()`.
#[test]
fn a_reply_with_an_unrooted_bank_below_s_still_completes_later_banks() {
    let mut rig = Rig::without_l();
    rig.begin(10);
    rig.covered(bank(11), BASE, 1_400);
    rig.start.on_loss(LossScope::Accounts, 1_500);
    rig.start.on_caught_up(1_600);
    rig.start.advance();
    assert_eq!(rig.p(), Some((10, 11)), "unclean until answered");
    assert_eq!(rig.ask(), Some(ChangedScope::FromSlot(10)));
    // An unrooted fork bank at slot 10 (< S = 11) before the rooted bank 11.
    rig.record(rig.id, Some(((10, 999), 0)), REPLY_MORE, 11);
    rig.last(Some((bank(11), CHANGED_ROOTED)), 11);
    rig.start.advance();
    assert_eq!(rig.p(), Some((11, 11)));
    assert_eq!(rig.start.fill_complete(11), Fill::Done);
}
