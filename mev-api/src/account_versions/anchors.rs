//! The trust of the bases, kept so that a root or a late damage, which
//! concerns every base, costs the same however many there are (design 31.2).
//!
//! Neither touches an anchor. Both are recorded here once, and an anchor
//! carries how much of the record it has seen. What it missed is worked out
//! when it is next looked at ([`Anchors::effective`]).

use super::{Provenance, marks::Marks};

/// What makes the base trustworthy: a baseline at or below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Anchor {
    /// When the baseline was read.
    pub(super) read: Provenance,
    /// The bank the baseline was read from. It contains every write of
    /// that bank and of its ancestors. For a full write of the feed, which
    /// contains its own bank only up to its `commit_seq`, this is the bank
    /// id below, and the anchor is carried from the start.
    pub(super) bank: u64,
    /// `None`: the base is an exact read. Otherwise it was carried through
    /// complete banks since, under this loss count.
    pub(super) carried: Option<u64>,
}

impl Anchor {
    pub(super) fn valid(&self, current: Provenance, losses: u64) -> bool {
        self.read == current && self.carried.is_none_or(|seen| seen == losses)
    }
}

/// The anchor after one more bank was folded into the base.
pub(super) fn extend(
    anchor: Option<Anchor>,
    complete: bool,
    current: Provenance,
    losses: u64,
) -> Option<Anchor> {
    anchor
        .filter(|anchor| complete && anchor.valid(current, losses))
        .map(|anchor| Anchor {
            carried: Some(losses),
            ..anchor
        })
}

/// An anchor as an account holds it. Only [`Anchors`] can tell whether it
/// still counts.
#[derive(Clone, Copy)]
pub(super) struct HeldAnchor {
    anchor: Anchor,
    /// [`Folds::count`] when it was set.
    folds: u64,
    /// [`Anchors::damages`] when it was set.
    damages: u64,
}

/// The banks folded into the bases so far.
///
/// [`extend`] lets an anchor through a row of banks if all are complete and
/// were folded under the anchor's provenance and one loss count. So it is
/// enough to know the last such row.
#[derive(Clone, Copy)]
pub(super) struct Folds {
    count: u64,
    /// The last row is that of the folds after this many.
    row_start: u64,
    read: Provenance,
    losses: u64,
}

pub(super) struct Anchors {
    folds: Folds,
    /// How often a bank at or below the root turned out to be damaged.
    damages: u64,
    /// The bank of every held anchor, marked with the number of the last
    /// damage of a later bank.
    banks: Marks,
}

impl Anchors {
    pub(super) fn new() -> Self {
        Self {
            folds: Folds {
                count: 0,
                row_start: 0,
                read: Provenance {
                    barrier: 0,
                    epoch: 0,
                },
                losses: 0,
            },
            damages: 0,
            banks: Marks::new(),
        }
    }

    /// One more bank goes into every base. Returns the folds before it, for
    /// the anchors of the accounts that the bank wrote: see
    /// [`Anchors::effective_before`].
    pub(super) fn fold(&mut self, complete: bool, current: Provenance, losses: u64) -> Folds {
        let before = self.folds;
        let folds = &mut self.folds;
        folds.count = folds.count.saturating_add(1);
        if !complete {
            folds.row_start = folds.count;
        } else if (folds.read, folds.losses) != (current, losses) {
            folds.row_start = before.count;
            folds.read = current;
            folds.losses = losses;
        }
        before
    }

    /// Banks that nothing is known of went into the bases: no anchor counts
    /// any more.
    pub(super) fn break_all(&mut self) {
        self.folds.count = self.folds.count.saturating_add(1);
        self.folds.row_start = self.folds.count;
    }

    /// A write of `bank`, at or below the root, may be missing from any
    /// base: every anchor goes except a baseline read from that bank or a
    /// later one, which contains the write.
    pub(super) fn damage(&mut self, bank: u64) {
        self.damages = self.damages.saturating_add(1);
        self.banks.mark_below(bank, self.damages);
    }

    /// The anchor as it is now; `None` if a fold or a damage ended it. The
    /// caller still has to ask whether it is [`Anchor::valid`].
    pub(super) fn effective(&self, held: Option<HeldAnchor>) -> Option<Anchor> {
        self.effective_before(&self.folds, held)
    }

    /// The same before the folds that came after `folds`.
    pub(super) fn effective_before(
        &self,
        folds: &Folds,
        held: Option<HeldAnchor>,
    ) -> Option<Anchor> {
        let held = held?;
        if held.damages != self.damages && self.banks.last_mark(held.anchor.bank) > held.damages {
            return None;
        }
        if held.folds == folds.count {
            return Some(held.anchor);
        }
        extend(
            Some(held.anchor),
            held.folds >= folds.row_start,
            folds.read,
            folds.losses,
        )
    }

    /// Makes `anchor` the anchor as of now. Every change of an account's
    /// anchor has to come through here: the bank of each one is counted.
    pub(super) fn set(&mut self, held: &mut Option<HeldAnchor>, anchor: Option<Anchor>) {
        let old = held.map(|held| held.anchor.bank);
        let new = anchor.map(|anchor| anchor.bank);
        if old != new {
            if let Some(bank) = old {
                self.banks.remove(bank);
            }
            if let Some(bank) = new {
                self.banks.insert(bank);
            }
        }
        *held = anchor.map(|anchor| HeldAnchor {
            anchor,
            folds: self.folds.count,
            damages: self.damages,
        });
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn take_steps(&self) -> u64 {
        self.banks.take_steps()
    }

    /// Checks that the banks of `held`, the anchors of all accounts, are
    /// what is marked.
    #[cfg(all(test, not(loom)))]
    #[allow(clippy::arithmetic_side_effects)]
    pub(super) fn audit(&self, held: impl Iterator<Item = HeldAnchor>) {
        let mut banks = std::collections::BTreeMap::new();
        for held in held {
            *banks.entry(held.anchor.bank).or_insert(0) += 1;
        }
        self.banks.audit(&banks);
    }
}
