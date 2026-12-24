//! What a change of the tree costs, what it reports as gone, and that the
//! indexes decide as the walk over every tracked bank did before them
//! (design 31.4). The reference is `crate::frozen::bank_tree`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    super::{
        tests::{Listed, banks_reply, created, event, lifecycle},
        *,
    },
    crate::{frozen::bank_tree as reference, wire::Framing},
};

/// `(slot, bank_id)`.
type BankRef = (u64, u64);

const ROOT: BankRef = (100, 10);

fn rooted(bank: BankRef) -> BankEvent {
    lifecycle(BankEventKind::Rooted, bank)
}

fn discarded(bank: BankRef) -> BankEvent {
    lifecycle(BankEventKind::Discarded, bank)
}

fn above_root(tree: &BankTree) -> Vec<u64> {
    tree.gone_above_root().collect()
}

// ------------------------------------------------------------------- the cost

/// Root 10 with the forks 10 <- 11 and 10 <- 12 <- 13, and `unrelated`
/// banks that stay when 11 becomes the root, of every kind that an index
/// could take for one to look at.
fn crowded(unrelated: u64) -> BankTree {
    const FIRST: u64 = 1_000_000;
    let mut tree = super::tests::seeded(100_000, ROOT);
    tree.on_event(&created((101, 11), ROOT, 1));
    tree.on_event(&created((101, 12), ROOT, 2));
    tree.on_event(&created((102, 13), (101, 12), 3));
    for n in 0..unrelated {
        let bank = (200 + n % 7, FIRST + n);
        tree.on_event(&match n % 4 {
            // Children of the next root, at whose slot their parent is.
            0 => created(bank, (101, 11), 4),
            // Grandchildren of it, on many forks.
            1 => created((300, bank.1), (200 + (n - 1) % 7, bank.1 - 1), 4),
            // Children of parents never seen, above the next root.
            2 => created(bank, (150, 100_000 + n), 4),
            // No parent known.
            _ => lifecycle(BankEventKind::Frozen, bank),
        });
    }
    assert!(tree.is_trusted());
    assert_eq!(tree.len() as u64, 4 + unrelated);
    tree.banks.take_visits();
    tree
}

/// Counts steps, not time: they have to be the same few however many banks
/// the event does not concern.
#[test]
fn a_change_does_not_look_at_unrelated_banks() {
    const MAX_STEPS: u64 = 32;
    let steps = |unrelated: u64| {
        let held = unrelated as usize;
        let mut steps = Vec::new();

        let mut tree = crowded(unrelated);
        assert!(matches!(
            tree.on_event(&rooted((101, 11))),
            TreeUpdate::Rooted(RootAdvance {
                connected: true,
                ..
            })
        ));
        steps.push(("root", tree.banks.take_visits()));
        assert_eq!(tree.len(), 1 + held);
        assert!(tree.is_trusted());
        tree.banks.audit();

        let mut tree = crowded(unrelated);
        assert_eq!(
            tree.on_event(&discarded((101, 12))),
            TreeUpdate::Removed(vec![12, 13])
        );
        steps.push(("discard", tree.banks.take_visits()));
        assert_eq!(tree.len(), 2 + held);

        assert_eq!(
            tree.on_event(&discarded((400, 2_000_000))),
            TreeUpdate::Removed(vec![2_000_000])
        );
        steps.push(("discard of an unknown bank", tree.banks.take_visits()));

        tree.on_event(&created((400, 2_000_001), (101, 11), 5));
        tree.on_event(&lifecycle(BankEventKind::Frozen, (400, 2_000_001)));
        steps.push(("a new bank", tree.banks.take_visits()));
        tree.banks.audit();
        steps
    };
    let few = steps(16);
    for (what, count) in &few {
        assert!(*count <= MAX_STEPS, "{what}: {count} steps");
    }
    assert!(few[0].1 > 0, "the steps are counted");
    for unrelated in [256, 4_096, 20_000] {
        assert_eq!(steps(unrelated), few, "{unrelated} unrelated banks");
    }
}

/// Applies a complete reply to a query announced before.
fn reply(tree: &mut BankTree, query_id: u64, root: BankRef, listed: &[Listed]) -> BanksOutcome {
    let bytes = banks_reply(query_id, root, 0, listed);
    tree.on_banks_reply(&BanksReplyView::parse(&bytes, Framing::Exact).unwrap())
}

/// Banks created after the query are none of the reply's business, and it
/// does not look at them.
#[test]
fn a_banks_reply_does_not_look_at_newer_banks() {
    let steps = |newer: u64| {
        let mut tree = BankTree::with_max_banks(100_000);
        tree.on_event(&rooted(ROOT));
        tree.on_event(&created((101, 11), ROOT, 1));
        tree.on_event(&created((101, 12), ROOT, 2));
        tree.on_event(&created((102, 13), (101, 12), 3));
        assert!(tree.begin_banks_query(1, 1_000));
        for n in 0..newer {
            tree.on_event(&created((200 + n % 7, 1_000_000 + n), (101, 11), 2_000 + n));
        }
        let before = tree.stamp();
        tree.banks.take_visits();
        let listed = [(100, 10, 99, 9, true), (101, 11, 100, 10, true)];
        assert_eq!(
            reply(&mut tree, 1, ROOT, &listed),
            BanksOutcome::Complete(None)
        );
        let steps = tree.banks.take_visits();
        assert_eq!(tree.gone_since(before), Some(&[12, 13][..]));
        assert_eq!(tree.len() as u64, 2 + newer);
        tree.banks.audit();
        steps
    };
    let few = steps(16);
    assert!((4..=32).contains(&few), "{few} steps");
    for newer in [256, 4_096, 20_000] {
        assert_eq!(steps(newer), few, "{newer} newer banks");
    }
}

/// What a reply removes goes in the order of the ids, not of the creation
/// times, which here run the other way.
#[test]
fn a_banks_reply_removes_by_ascending_id() {
    let mut tree = BankTree::with_max_banks(4);
    tree.on_event(&rooted(ROOT));
    for (id, ns) in [(11, 30), (12, 20), (13, 10)] {
        tree.on_event(&created((101, id), ROOT, ns));
    }
    // Room for two more tombstones: that of 11 is forced out.
    tree.on_event(&discarded((105, 20)));
    tree.on_event(&discarded((105, 21)));
    assert!(tree.begin_banks_query(1, 1_000));
    let before = tree.stamp();
    let listed = [(100, 10, 99, 9, true)];
    assert_eq!(
        reply(&mut tree, 1, ROOT, &listed),
        BanksOutcome::Complete(None)
    );
    assert_eq!(tree.gone_since(before), Some(&[11, 12, 13][..]));
    assert_eq!(above_root(&tree), [12, 13, 20, 21]);
}

/// A bank first known without its creation time gets it from its `created`
/// event: after that it counts as newer than the query.
#[test]
fn a_late_creation_time_keeps_a_bank_out_of_an_older_reply() {
    let mut tree = BankTree::new();
    tree.on_event(&rooted(ROOT));
    tree.on_event(&lifecycle(BankEventKind::Frozen, (103, 20)));
    tree.on_event(&lifecycle(BankEventKind::Frozen, (103, 21)));
    assert!(tree.begin_banks_query(1, 1_000));
    tree.on_event(&created((103, 20), ROOT, 2_000));
    tree.banks.audit();
    let listed = [(100, 10, 99, 9, true)];
    assert_eq!(
        reply(&mut tree, 1, ROOT, &listed),
        BanksOutcome::Complete(None)
    );
    assert_eq!(tree.state(20), BankState::Frozen);
    assert_eq!(tree.state(21), BankState::Removed);
}

// --------------------------------------------------------- what a change names

#[test]
fn the_stamp_names_what_one_operation_took() {
    let mut tree = BankTree::new();
    let start = tree.stamp();
    assert_eq!(tree.gone_since(start), Some(&[][..]));
    tree.on_event(&rooted(ROOT));
    assert_eq!(tree.gone_since(start), Some(&[][..]), "a first root");
    let root = tree.stamp();
    assert_ne!(root, start);
    // What takes nothing away does not count.
    tree.on_event(&created((101, 11), ROOT, 1));
    tree.on_event(&created((101, 12), ROOT, 2));
    tree.on_event(&created((102, 13), (101, 12), 3));
    tree.on_event(&lifecycle(BankEventKind::Frozen, (101, 11)));
    tree.on_loss();
    assert_eq!(tree.stamp(), root);
    assert_eq!(tree.gone_since(root), Some(&[][..]));

    // One root, with the old root compacted and a fork pruned.
    tree.on_event(&rooted((101, 11)));
    assert_eq!(tree.gone_since(root), Some(&[10, 12, 13][..]));
    let advanced = tree.stamp();
    // A bank this tree never saw.
    tree.on_event(&discarded((105, 20)));
    assert_eq!(tree.gone_since(advanced), Some(&[20][..]));
    assert_eq!(tree.gone_since(root), None, "two operations ago");
    assert_eq!(tree.gone_since(tree.stamp()), Some(&[][..]));

    // Another tree with the same history, and one that is ahead.
    let mut other = BankTree::new();
    other.on_event(&rooted(ROOT));
    assert_eq!(other.gone_since(root), None);
    assert_eq!(tree.gone_since(other.stamp()), None);
}

#[test]
fn what_is_gone_above_the_root() {
    let mut tree = BankTree::new();
    tree.on_event(&discarded((95, 5)));
    tree.on_event(&discarded((110, 40)));
    assert_eq!(above_root(&tree), [5, 40], "no root");
    tree.on_event(&rooted(ROOT));
    assert_eq!(above_root(&tree), [40], "5 is below the root");

    // The root goes back to a bank with a lower id that was removed: the
    // root it replaces is compacted above it.
    tree.on_event(&created((101, 11), ROOT, 1));
    tree.on_event(&discarded((101, 11)));
    tree.on_event(&created((102, 12), ROOT, 2));
    tree.on_event(&rooted((102, 12)));
    let before = tree.stamp();
    assert!(matches!(
        tree.on_event(&rooted((103, 11))),
        TreeUpdate::Rooted(_)
    ));
    assert_eq!(tree.state(12), BankState::Compacted);
    assert_eq!(above_root(&tree), [40, 12]);
    assert_eq!(tree.gone_since(before), Some(&[12][..]));
}

/// A bank whose `created` event comes late and names a parent that is gone
/// stays until something is removed or rooted.
#[test]
fn a_late_child_of_a_gone_parent_goes_with_the_next_removal() {
    let mut tree = BankTree::new();
    tree.on_event(&rooted(ROOT));
    tree.on_event(&lifecycle(BankEventKind::Frozen, (103, 20)));
    tree.on_event(&created((104, 21), (103, 20), 1));
    tree.on_event(&discarded((101, 12)));
    let before = tree.stamp();
    assert_eq!(
        tree.on_event(&created((103, 20), (101, 12), 2)),
        TreeUpdate::Changed
    );
    assert_eq!(tree.state(20), BankState::Frozen);
    assert_eq!(tree.stamp(), before);
    assert_eq!(
        tree.on_event(&discarded((102, 15))),
        TreeUpdate::Removed(vec![15, 20, 21])
    );
    assert_eq!(tree.gone_since(before), Some(&[15, 20, 21][..]));
}

/// A tombstone forced out by the very operation that made it is named, and
/// does not take the children: their parent is unknown when they are judged.
#[test]
fn a_tombstone_forced_out_at_once_is_still_named() {
    let mut tree = super::tests::seeded(3, ROOT);
    tree.on_event(&created((101, 11), ROOT, 1));
    tree.on_event(&created((102, 12), (101, 11), 2));
    for bank in [(105, 20), (106, 21), (107, 22)] {
        tree.on_event(&discarded(bank));
    }
    assert!(tree.is_trusted());
    let before = tree.stamp();
    assert_eq!(
        tree.on_event(&discarded((101, 11))),
        TreeUpdate::Removed(vec![11])
    );
    assert!(!tree.is_trusted());
    assert_eq!(tree.state_at(11, 101), BankState::Unknown);
    assert_eq!(tree.state(12), BankState::Live);
    assert_eq!(tree.gone_since(before), Some(&[11][..]));
    assert_eq!(above_root(&tree), [20, 21, 22]);
    tree.banks.audit();
}

/// A complete `BANKS_REPLY` is one operation, with what it does not list and
/// what goes along.
#[test]
fn a_banks_reply_names_what_it_took() {
    let mut tree = BankTree::new();
    tree.on_event(&rooted(ROOT));
    tree.on_event(&created((101, 11), ROOT, 1));
    tree.on_event(&created((101, 12), ROOT, 2));
    tree.on_event(&created((102, 13), (101, 11), 3));
    assert!(tree.begin_banks_query(1, 5_000));
    // Newer than the query, so not removed for being missing in the reply.
    tree.on_event(&created((103, 14), (102, 13), 9_000));
    let before = tree.stamp();
    let listed = [(100, 10, 99, 9, true), (101, 12, 100, 10, true)];
    assert_eq!(
        reply(&mut tree, 1, ROOT, &listed),
        BanksOutcome::Complete(None)
    );
    assert_eq!(tree.len(), 2);
    assert_eq!(tree.gone_since(before), Some(&[11, 13, 14][..]));
    tree.banks.audit();
}

// ----------------------------------------------------- against the old walk

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, end: u64) -> u64 {
        self.next() % end
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> Option<T> {
        (!from.is_empty()).then(|| from[self.below(from.len() as u64) as usize])
    }
}

/// Two ids to a slot.
fn usual_slot(id: u64) -> u64 {
    100 + id / 2
}

/// The situations a run has to reach for its comparison to mean anything.
#[derive(Debug, Default)]
struct Reached {
    connected_roots: u64,
    roots_back: u64,
    subtrees: u64,
    deferred: u64,
    forced_out: u64,
    replies: u64,
    replies_removing: u64,
    /// Not listed were both banks older and banks newer than the query.
    replies_sparing: u64,
}

struct Pair {
    tree: BankTree,
    old: reference::BankTree,
    rng: Rng,
    ns: u64,
    query_id: u64,
}

impl Pair {
    fn new(max_banks: usize, seed: u64) -> Self {
        Self {
            tree: BankTree::with_max_banks(max_banks),
            old: reference::BankTree::with_max_banks(max_banks),
            rng: Rng(seed),
            ns: 1,
            query_id: 0,
        }
    }

    /// `(slot, id)` of the tracked banks.
    fn tracked(&self) -> Vec<BankRef> {
        self.old.banks().map(|(id, bank)| (bank.slot, id)).collect()
    }

    /// First id of the few that the steps use: some below the root.
    fn first_id(&self) -> u64 {
        self.old.root().unwrap_or(4).saturating_sub(4)
    }

    fn bank(&mut self) -> BankRef {
        let id = self.first_id() + self.rng.below(16);
        let slot = match self.old.get(id) {
            Some(bank) => bank.slot,
            None => usual_slot(id),
        };
        let off = if self.rng.one_in(6) {
            1 + self.rng.below(5)
        } else {
            0
        };
        (slot + off, id)
    }

    fn parent_of(&mut self, id: u64) -> BankRef {
        let lower: Vec<BankRef> = self
            .tracked()
            .into_iter()
            .filter(|(_, bank)| *bank < id)
            .collect();
        match self.rng.pick(&lower) {
            Some(bank) if !self.rng.one_in(3) => bank,
            // Often gone, or never seen.
            _ => {
                let parent = id.saturating_sub(1 + self.rng.below(6));
                (usual_slot(parent), parent)
            }
        }
    }

    fn listing(&mut self) -> (BankRef, Vec<Listed>) {
        let tracked = self.tracked();
        let current = self
            .old
            .root()
            .and_then(|id| Some((self.old.root_slot()?, id)));
        let root = match current {
            Some(root) if !self.rng.one_in(3) => root,
            _ => self.rng.pick(&tracked).unwrap_or(ROOT),
        };
        let mut listed = vec![(
            root.0,
            root.1,
            root.0.saturating_sub(1),
            root.1.saturating_sub(1),
            true,
        )];
        for (slot, id) in tracked {
            if id <= root.1 || slot <= root.0 || self.rng.one_in(4) {
                continue;
            }
            let bank = self.old.get(id).unwrap();
            let parent = match (bank.parent_slot, bank.parent) {
                (Some(slot), Some(parent)) => (slot, parent),
                _ if self.rng.one_in(2) => root,
                _ => self.parent_of(id),
            };
            listed.push((slot, id, parent.0, parent.1, self.rng.one_in(2)));
        }
        if self.rng.one_in(2) {
            let last = listed.iter().map(|bank| bank.1).max().unwrap();
            let id = last + 1 + self.rng.below(3);
            if self.old.get(id).is_none() {
                let parent = self.parent_of(id);
                let slot = usual_slot(id).max(root.0 + 1).max(parent.0 + 1);
                listed.push((slot, id, parent.0, parent.1, false));
            }
        }
        (root, listed)
    }

    fn event(&mut self, event: &BankEvent, reached: &mut Reached) -> String {
        let root_before = self.old.root();
        let update = self.tree.on_event(event);
        let expected = self.old.on_event(event);
        assert_eq!(format!("{update:?}"), format!("{expected:?}"));
        match &update {
            TreeUpdate::Rooted(advance) => {
                reached.connected_roots += u64::from(advance.connected);
                reached.roots_back += u64::from(root_before > self.tree.root());
            }
            TreeUpdate::Removed(gone) => {
                reached.subtrees += u64::from(gone.len() > 1);
                // Its tombstone did not outlive the event.
                let first = event.prefix.bank_id;
                reached.forced_out += u64::from(!self.tree.removed.contains_key(&first));
            }
            _ => {}
        }
        format!("{:?} {:?} {update:?}", event.kind(), event.prefix)
    }

    fn step(&mut self, reached: &mut Reached) -> String {
        self.ns += 1;
        match self.rng.below(100) {
            0..45 => {
                let bank = self.bank();
                let parent = self.parent_of(bank.1);
                self.event(&created(bank, parent, self.ns), reached)
            }
            45..60 => {
                let bank = self.bank();
                self.event(&lifecycle(BankEventKind::Frozen, bank), reached)
            }
            60..70 => {
                let root = self.old.root();
                let mut ahead = self.tracked();
                ahead.retain(|(_, id)| Some(*id) > root);
                let bank = match self.rng.pick(&ahead) {
                    Some(bank) if !self.rng.one_in(3) => bank,
                    _ => self.bank(),
                };
                self.event(&rooted(bank), reached)
            }
            70..84 => {
                let bank = self.bank();
                let kind = if self.rng.one_in(2) {
                    BankEventKind::Dead
                } else {
                    BankEventKind::Discarded
                };
                self.event(&event(kind, bank, (0, 0), self.ns), reached)
            }
            84..86 => {
                self.tree.on_loss();
                self.old.on_loss();
                "loss".to_owned()
            }
            86..93 => {
                self.query_id += 1;
                assert!(self.tree.begin_banks_query(self.query_id, self.ns));
                assert!(self.old.begin_banks_query(self.query_id, self.ns));
                "query".to_owned()
            }
            _ => {
                let (root, listed) = self.listing();
                let bytes = banks_reply(self.query_id, root, 0, &listed);
                let view = BanksReplyView::parse(&bytes, Framing::Exact).unwrap();
                let before = self.tree.stamp();
                let issued_ns = self.tree.pending.as_ref().map(|query| query.issued_ns);
                let newer: Vec<bool> = self
                    .old
                    .banks()
                    .filter(|(id, _)| listed.iter().all(|bank| bank.1 != *id))
                    .map(|(_, bank)| Some(bank.created_ns) > issued_ns)
                    .collect();
                let outcome = self.tree.on_banks_reply(&view);
                let expected = self.old.on_banks_reply(&view);
                assert_eq!(format!("{outcome:?}"), format!("{expected:?}"));
                if let BanksOutcome::Complete(advance) = &outcome {
                    let gone = self.tree.gone_since(before).unwrap();
                    reached.replies += 1;
                    reached.replies_removing += u64::from(advance.is_none() && !gone.is_empty());
                    reached.replies_sparing +=
                        u64::from(newer.contains(&true) && newer.contains(&false));
                }
                format!("reply {root:?} {listed:?} {outcome:?}")
            }
        }
    }

    fn compare(&self) {
        let (tree, old) = (&self.tree, &self.old);
        assert_eq!(tree.is_trusted(), old.is_trusted(), "trusted");
        assert_eq!(tree.root(), old.root(), "root");
        assert_eq!(tree.root_slot(), old.root_slot(), "root slot");
        assert_eq!(tree.len(), old.len(), "length");
        for ((id, bank), (old_id, old_bank)) in tree.banks().zip(old.banks()) {
            assert_eq!(
                (id, format!("{bank:?}")),
                (old_id, format!("{old_bank:?}")),
                "banks"
            );
        }
        // Two types with the same variants in the same order.
        for (slot, id) in self.places() {
            assert_eq!(
                tree.state_at(id, slot) as u8,
                old.state_at(id, slot) as u8,
                "state of {id} at {slot}"
            );
            assert_eq!(tree.state(id) as u8, old.state(id) as u8, "state of {id}");
        }
    }

    /// Banks, tracked or not, at the slots that a record could give them.
    fn places(&self) -> Vec<BankRef> {
        let first = self.first_id();
        let mut places = self.tracked();
        for id in first..first + 20 {
            places.extend([0, 2, 5].map(|off| (usual_slot(id) + off, id)));
        }
        places
    }

    fn is_gone(&self, (slot, id): BankRef) -> bool {
        matches!(
            self.tree.state_at(id, slot),
            BankState::Compacted | BankState::Removed | BankState::Stale
        )
    }

    /// What [`BankTree::gone_since`] and [`BankTree::gone_above_root`]
    /// promise, for the banks in `alive` before the last operation.
    fn check_gone(&self, before: TreeStamp, alive: &[BankRef]) {
        let root = self.tree.root().zip(self.tree.root_slot());
        let behind = |(slot, id): BankRef| root.is_some_and(|(root, at)| id <= root || slot <= at);
        let gone = self.tree.gone_since(before).expect("one operation");
        for bank in alive {
            assert!(
                !self.is_gone(*bank) || behind(*bank) || gone.contains(&bank.1),
                "{bank:?} went unnamed"
            );
        }
        let above = above_root(&self.tree);
        for bank in self.places() {
            assert!(
                !self.is_gone(bank) || behind(bank) || above.contains(&bank.1),
                "{bank:?} is gone above the root"
            );
        }
    }
}

#[test]
fn the_indexes_decide_as_the_walk_did() {
    let mut reached = Reached::default();
    for max_banks in [3, 6, 64] {
        for seed in 0..60 {
            let mut pair = Pair::new(max_banks, seed);
            let mut log: Vec<String> = Vec::new();
            for step in 0..250 {
                let before = pair.tree.stamp();
                let mut alive = pair.places();
                alive.retain(|bank| !pair.is_gone(*bank));
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let what = pair.step(&mut reached);
                    pair.tree.banks.audit();
                    pair.compare();
                    pair.check_gone(before, &alive);
                    what
                }));
                match outcome {
                    Ok(what) => log.push(what),
                    Err(_) => panic!(
                        "max_banks {max_banks}, seed {seed}, step {step}, after {:#?}",
                        &log[log.len().saturating_sub(12)..]
                    ),
                }
                reached.deferred += u64::from(!pair.tree.suspects.is_empty());
            }
        }
    }
    let Reached {
        connected_roots,
        roots_back,
        subtrees,
        deferred,
        forced_out,
        replies,
        replies_removing,
        replies_sparing,
    } = reached;
    for count in [
        connected_roots,
        roots_back,
        subtrees,
        deferred,
        forced_out,
        replies,
        replies_removing,
        replies_sparing,
    ] {
        assert!(count > 0, "{reached:?}");
    }
}
