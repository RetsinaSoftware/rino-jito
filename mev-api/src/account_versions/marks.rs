//! Marks on every held bank id below a given one, set without a visit to
//! each (design 31.2).

use super::{slab::Slab, steps::Steps};

/// A set of bank ids, each counted as often as it was inserted, in a binary
/// radix tree without one-child nodes: `n` distinct ids take `2n - 1` nodes
/// and no path is longer than the 64 bits of an id and its leaf.
///
/// A mark stands on the highest nodes with nothing but marked ids below
/// them, so setting one takes a single path. The mark of an id is the
/// highest on its path.
pub(super) struct Marks {
    nodes: Slab<Node>,
    root: Option<usize>,
    steps: Steps,
}

struct Node {
    /// The lowest id that can be below this node: the bits its ids share,
    /// followed by zeros.
    first: u64,
    /// How many low bits are not shared; 0 for a leaf.
    bits: u32,
    mark: u64,
    kind: Kind,
}

enum Kind {
    Leaf {
        count: usize,
    },
    /// The ids with the highest bit not shared clear, and those with it set.
    Fork {
        low: usize,
        high: usize,
    },
}

/// The lowest `bits` bits.
fn low_bits(bits: u32) -> u64 {
    u64::MAX
        .checked_shr(u64::BITS.saturating_sub(bits))
        .unwrap_or(0)
}

impl Node {
    fn leaf(id: u64) -> Self {
        Self {
            first: id,
            bits: 0,
            mark: 0,
            kind: Kind::Leaf { count: 1 },
        }
    }

    fn covers(&self, id: u64) -> bool {
        id & !low_bits(self.bits) == self.first
    }

    fn last(&self) -> u64 {
        self.first | low_bits(self.bits)
    }

    /// The lowest id that can be below the high child.
    fn middle(&self) -> u64 {
        let highest = low_bits(self.bits) & !low_bits(self.bits.saturating_sub(1));
        self.first | highest
    }

    /// The child towards `id`, which this node covers, and the other one.
    fn toward(&self, id: u64) -> Option<(usize, usize)> {
        match self.kind {
            Kind::Leaf { .. } => None,
            Kind::Fork { low, high } if id < self.middle() => Some((low, high)),
            Kind::Fork { low, high } => Some((high, low)),
        }
    }
}

impl Marks {
    pub(super) fn new() -> Self {
        Self {
            nodes: Slab::new(),
            root: None,
            steps: Steps::default(),
        }
    }

    /// Puts `new` where `old` was below `parent`, or at the top.
    fn relink(&mut self, parent: Option<usize>, old: usize, new: usize) {
        let Some(parent) = parent else {
            self.root = Some(new);
            return;
        };
        if let Some(Node {
            kind: Kind::Fork { low, high },
            ..
        }) = self.nodes.get_mut(parent)
        {
            let link = if *low == old { low } else { high };
            *link = new;
        }
    }

    /// Adds one `id`. It may inherit marks set before.
    pub(super) fn insert(&mut self, id: u64) {
        let Some(mut at) = self.root else {
            self.root = Some(self.nodes.insert(Node::leaf(id)));
            return;
        };
        let mut parent = None;
        let beside = loop {
            self.steps.count();
            let Some(node) = self.nodes.get_mut(at) else {
                return;
            };
            if !node.covers(id) {
                break node.first;
            }
            if let Kind::Leaf { count } = &mut node.kind {
                *count = count.saturating_add(1);
                return;
            }
            let Some((next, _)) = node.toward(id) else {
                return;
            };
            parent = Some(at);
            at = next;
        };
        // A fork at the first bit that differs. It has no mark: those on the
        // node it goes above are about that node's ids only.
        let bits = u64::BITS.saturating_sub((beside ^ id).leading_zeros());
        let leaf = self.nodes.insert(Node::leaf(id));
        let (low, high) = if id < beside { (leaf, at) } else { (at, leaf) };
        let fork = self.nodes.insert(Node {
            first: id & !low_bits(bits),
            bits,
            mark: 0,
            kind: Kind::Fork { low, high },
        });
        self.relink(parent, at, fork);
    }

    /// Takes one `id` back.
    pub(super) fn remove(&mut self, id: u64) {
        let Some(mut at) = self.root else {
            return;
        };
        let mut above = None;
        let mut parent: Option<(usize, usize)> = None;
        loop {
            self.steps.count();
            let Some(node) = self.nodes.get_mut(at) else {
                return;
            };
            if !node.covers(id) {
                return;
            }
            if let Kind::Leaf { count } = &mut node.kind {
                *count = count.saturating_sub(1);
                if *count != 0 {
                    return;
                }
                break;
            }
            let Some((next, other)) = node.toward(id) else {
                return;
            };
            above = parent.map(|(fork, _)| fork);
            parent = Some((at, other));
            at = next;
        }
        self.nodes.remove(at);
        let Some((fork, other)) = parent else {
            self.root = None;
            return;
        };
        // The other child takes the place of the fork, and its mark.
        let mark = self.nodes.remove(fork).map_or(0, |fork| fork.mark);
        if let Some(other) = self.nodes.get_mut(other) {
            other.mark = other.mark.max(mark);
        }
        self.relink(above, fork, other);
    }

    /// Marks every held id below `end`. `mark` is higher than all before.
    pub(super) fn mark_below(&mut self, end: u64, mark: u64) {
        let mut next = self.root;
        while let Some(at) = next {
            self.steps.count();
            let Some(node) = self.nodes.get_mut(at) else {
                return;
            };
            if node.last() < end {
                node.mark = mark;
                return;
            }
            let Kind::Fork { low, high } = node.kind else {
                return;
            };
            if node.first >= end {
                return;
            }
            // At most one child has ids on both sides of `end`.
            next = if end > node.middle() {
                if let Some(low) = self.nodes.get_mut(low) {
                    low.mark = mark;
                }
                Some(high)
            } else {
                Some(low)
            };
        }
    }

    /// The last mark set on `id`, or before it was inserted on ids around
    /// it. 0 without one.
    pub(super) fn last_mark(&self, id: u64) -> u64 {
        let mut mark = 0;
        let mut next = self.root;
        while let Some(node) = next.and_then(|at| self.nodes.get(at)) {
            self.steps.count();
            mark = mark.max(node.mark);
            next = node.toward(id).map(|(child, _)| child);
        }
        mark
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn take_steps(&self) -> u64 {
        self.steps.take()
    }

    /// Checks the form of the tree, and that it holds `ids`.
    #[cfg(all(test, not(loom)))]
    #[allow(clippy::expect_used, clippy::arithmetic_side_effects)]
    pub(super) fn audit(&self, ids: &std::collections::BTreeMap<u64, usize>) {
        let mut found = std::collections::BTreeMap::new();
        let mut open: Vec<usize> = self.root.into_iter().collect();
        while let Some(at) = open.pop() {
            let node = self.nodes.get(at).expect("linked");
            match node.kind {
                Kind::Leaf { count } => {
                    assert_eq!(node.bits, 0);
                    assert!(count > 0);
                    assert_eq!(found.insert(node.first, count), None);
                }
                Kind::Fork { low, high } => {
                    let [low_node, high_node] =
                        [low, high].map(|child| self.nodes.get(child).expect("linked"));
                    assert!(node.first <= low_node.first && low_node.last() < node.middle());
                    assert!(node.middle() <= high_node.first && high_node.last() <= node.last());
                    open.extend([low, high]);
                }
            }
        }
        assert_eq!(&found, ids);
        assert_eq!(self.nodes.len(), (2 * ids.len()).saturating_sub(1));
    }
}
