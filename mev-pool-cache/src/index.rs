//! The keys of an open cache file: which index slot of the file holds a
//! key, and which bytes of the data area are its.
//!
//! A table of fixed size, made once when the file is opened, from the
//! number of index slots of the file. Nothing here allocates, frees or
//! rebuilds after that, whatever is stored and removed: a store or a
//! removal in a callback costs the cells it looks at and nothing else.
//!
//! - **Cells.** Open addressing with linear probing over `u32` cells: 0 for
//!   an empty cell, otherwise the number of an index slot plus one. The
//!   table has the smallest power of two of cells that is at least twice
//!   the number of index slots, so at least half of it is empty with every
//!   slot in use.
//! - **Removal** leaves no marker: the later entries of the run are moved
//!   back into the hole. So the runs do not grow with the number of
//!   replacements, only with what is held.
//! - **Hash.** `std`'s keyed hash with a seed drawn at every open and kept
//!   in memory only. Anyone can create accounts with chosen keys; with the
//!   seed unknown they cannot choose keys that land in one run.
//! - **Places.** One per index slot of the file: the key and the data range
//!   of the entry in that slot, so that a lookup compares keys in memory.
//!
//! What a call looks at is one run of the table. A run is short in
//! expectation at this load (about 1.5 cells for a key that is held, 2.5
//! for one that is not, and the rest of its run for a removal), but there
//! is no small strict limit: the strict one is the number of entries held.
//! [`Index::shape`] reports the longest run, for measurements.

use {
    crate::file::Pubkey,
    core::cell::Cell,
    std::{collections::hash_map::RandomState, hash::BuildHasher},
};

/// Memory the table takes for each index slot of the file, at most: 48
/// bytes for the place and up to four cells of 4 bytes.
pub const INDEX_BYTES_PER_SLOT: u64 = 64;

/// The most index slots a file can have: a cell names a slot in 32 bits.
pub const MAX_INDEX_SLOTS: u64 = (u32::MAX as u64).saturating_sub(1);

/// `offset` of a place whose slot holds no entry.
const UNUSED: u64 = u64::MAX;

/// The entry of a key: its index slot and its data range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub index: u64,
    pub offset: u64,
    /// Bytes of the data range: the length rounded up to the data step.
    pub range: u64,
}

#[derive(Clone, Copy)]
struct Place {
    key: Pubkey,
    offset: u64,
    range: u64,
}

const NO_PLACE: Place = Place {
    key: [0; 32],
    offset: UNUSED,
    range: 0,
};

/// The size of the table and its longest run of used cells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexShape {
    /// Cells of the table.
    pub cells: u64,
    /// Bytes of memory the table takes.
    pub bytes: u64,
    /// Entries held.
    pub held: u64,
    /// The longest run of used cells, which is the most cells one call can
    /// look at now.
    pub longest_run: u64,
}

pub(crate) struct Index {
    hasher: RandomState,
    cells: Box<[u32]>,
    mask: usize,
    places: Box<[Place]>,
    len: u64,
    /// Cells looked at since the counters were reset, and the most by one
    /// call.
    looked: Cell<u64>,
    longest: Cell<u64>,
}

impl Index {
    /// A table for `slots` index slots. `None` if there are none or more
    /// than [`MAX_INDEX_SLOTS`].
    pub fn new(slots: u64) -> Option<Self> {
        if slots == 0 || slots > MAX_INDEX_SLOTS {
            return None;
        }
        let slots = usize::try_from(slots).ok()?;
        let cells = slots.checked_mul(2)?.checked_next_power_of_two()?;
        Some(Self {
            hasher: RandomState::new(),
            cells: vec![0u32; cells].into_boxed_slice(),
            mask: cells.checked_sub(1)?,
            places: vec![NO_PLACE; slots].into_boxed_slice(),
            len: 0,
            looked: Cell::new(0),
            longest: Cell::new(0),
        })
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    /// Cells looked at since the last reset, and the most by one call.
    pub fn looked(&self) -> (u64, u64) {
        (self.looked.get(), self.longest.get())
    }

    pub fn reset_counters(&self) {
        self.looked.set(0);
        self.longest.set(0);
    }

    fn note(&self, cells: u64) {
        self.looked.set(self.looked.get().saturating_add(cells));
        self.longest.set(self.longest.get().max(cells));
    }

    /// The cell a key's run starts at.
    fn home(&self, key: &Pubkey) -> usize {
        // Only the low bits are used; the mask is below `usize::MAX`.
        usize::try_from(self.hasher.hash_one(key) & u64::try_from(self.mask).unwrap_or(0))
            .unwrap_or(0)
    }

    fn next(&self, at: usize) -> usize {
        at.wrapping_add(1) & self.mask
    }

    /// The index slot a cell names.
    fn slot_of(cell: u32) -> Option<usize> {
        usize::try_from(cell.checked_sub(1)?).ok()
    }

    /// Where `key` is: `Ok` with its cell and its index slot, or `Err`
    /// with the empty cell that ends its run. The second number is how
    /// many cells were looked at.
    fn find(&self, key: &Pubkey) -> (Result<(usize, usize), usize>, u64) {
        let mut at = self.home(key);
        let mut looked = 0u64;
        loop {
            looked = looked.saturating_add(1);
            let cell = self.cells.get(at).copied().unwrap_or(0);
            let Some(slot) = Self::slot_of(cell) else {
                return (Err(at), looked);
            };
            if self.places.get(slot).is_some_and(|place| place.key == *key) {
                return (Ok((at, slot)), looked);
            }
            at = self.next(at);
        }
    }

    fn held(&self, slot: usize) -> Option<Held> {
        let place = self.places.get(slot)?;
        (place.offset != UNUSED).then(|| Held {
            index: u64::try_from(slot).unwrap_or(u64::MAX),
            offset: place.offset,
            range: place.range,
        })
    }

    pub fn get(&self, key: &Pubkey) -> Option<Held> {
        let (found, looked) = self.find(key);
        self.note(looked);
        self.held(found.ok()?.1)
    }

    pub fn contains(&self, key: &Pubkey) -> bool {
        self.get(key).is_some()
    }

    /// Puts `key` at the index slot `held.index`, which must hold no other
    /// key. Returns what the key had before, in another slot.
    pub fn insert(&mut self, key: &Pubkey, held: Held) -> Option<Held> {
        let slot = usize::try_from(held.index).ok()?;
        let cell = u32::try_from(slot.checked_add(1)?).ok()?;
        let (found, looked) = self.find(key);
        self.note(looked);
        let (at, old) = match found {
            Ok((at, old_slot)) => {
                let old = self.held(old_slot);
                if let Some(place) = self.places.get_mut(old_slot) {
                    *place = NO_PLACE;
                }
                (at, old)
            }
            Err(at) => {
                self.len = self.len.saturating_add(1);
                (at, None)
            }
        };
        if let Some(place) = self.places.get_mut(slot) {
            *place = Place {
                key: *key,
                offset: held.offset,
                range: held.range,
            };
        }
        if let Some(place) = self.cells.get_mut(at) {
            *place = cell;
        }
        old
    }

    /// Takes `key` out. The later cells of its run move back, so that no
    /// marker stays behind.
    pub fn remove(&mut self, key: &Pubkey) -> Option<Held> {
        let (found, mut looked) = self.find(key);
        let Ok((at, slot)) = found else {
            self.note(looked);
            return None;
        };
        let held = self.held(slot);
        if let Some(place) = self.places.get_mut(slot) {
            *place = NO_PLACE;
        }
        self.len = self.len.saturating_sub(1);
        let mut hole = at;
        let mut next = self.next(at);
        loop {
            looked = looked.saturating_add(1);
            let cell = self.cells.get(next).copied().unwrap_or(0);
            let Some(other) = Self::slot_of(cell) else {
                break;
            };
            let home = self
                .places
                .get(other)
                .map_or(next, |place| self.home(&place.key));
            // The entry at `next` may move to the hole unless its own run
            // starts after the hole: distances are taken around the table.
            let from_home = next.wrapping_sub(home) & self.mask;
            let from_hole = next.wrapping_sub(hole) & self.mask;
            if from_home >= from_hole {
                if let Some(place) = self.cells.get_mut(hole) {
                    *place = cell;
                }
                hole = next;
            }
            next = self.next(next);
        }
        if let Some(place) = self.cells.get_mut(hole) {
            *place = 0;
        }
        self.note(looked);
        held
    }

    /// Every entry, by index slot. Looks at every place: not for a
    /// callback.
    pub fn iter(&self) -> impl Iterator<Item = Held> + '_ {
        (0..self.places.len()).filter_map(|slot| self.held(slot))
    }

    /// Size and longest run. Looks at every cell: not for a callback.
    pub fn shape(&self) -> IndexShape {
        let cells = self.cells.len();
        let mut longest = 0u64;
        let mut run = 0u64;
        // Twice around, so that a run across the end is counted whole.
        for at in 0..cells.saturating_mul(2) {
            if self.cells.get(at & self.mask).copied().unwrap_or(0) == 0 {
                run = 0;
            } else {
                run = run.saturating_add(1);
                longest = longest.max(run);
            }
        }
        let cells = u64::try_from(cells).unwrap_or(u64::MAX);
        let places = u64::try_from(self.places.len()).unwrap_or(u64::MAX);
        IndexShape {
            cells,
            bytes: cells
                .saturating_mul(4)
                .saturating_add(places.saturating_mul(48)),
            held: self.len,
            longest_run: longest.min(self.len),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use {super::*, std::collections::HashMap};

    fn key(n: u64) -> Pubkey {
        let mut key = [0x5A; 32];
        key[..8].copy_from_slice(&n.to_le_bytes());
        key
    }

    fn held(index: u64) -> Held {
        Held {
            index,
            offset: index * 64,
            range: 64,
        }
    }

    #[test]
    fn a_place_is_48_bytes() {
        assert_eq!(core::mem::size_of::<Place>(), 48);
        assert!(Index::new(0).is_none());
        assert!(Index::new(MAX_INDEX_SLOTS + 1).is_none());
        for slots in [1u64, 2, 3, 64, 1000, 4096, 70_000] {
            let index = Index::new(slots).unwrap();
            let shape = index.shape();
            assert!(shape.cells >= 2 * slots && shape.cells < 4 * slots.max(1) + 1);
            assert!(shape.cells.is_power_of_two());
            assert!(shape.bytes <= INDEX_BYTES_PER_SLOT * slots, "{slots}");
        }
    }

    /// Against a model, with every slot in use and many replacements:
    /// the same answers as a `HashMap`, and no run that grows with the
    /// number of replacements.
    #[test]
    fn the_table_agrees_with_a_map_through_many_replacements() {
        const SLOTS: u64 = 1024;
        let mut index = Index::new(SLOTS).unwrap();
        let mut model: HashMap<Pubkey, Held> = HashMap::new();
        let mut free: Vec<u64> = (0..SLOTS).rev().collect();
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = 0u64;
        let mut longest_full = 0;
        for round in 0..200_000u64 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let full = free.is_empty();
            let roll = x & 3;
            if full || (roll == 0 && !model.is_empty()) {
                // Remove one that is held.
                let victim = *model.keys().nth((x >> 8) as usize % model.len()).unwrap();
                let was = index.remove(&victim).unwrap();
                assert_eq!(Some(was), model.remove(&victim));
                free.push(was.index);
                assert_eq!(index.remove(&victim), None);
            } else if roll == 1 && !model.is_empty() {
                // Update: the key moves to another slot.
                let known = *model.keys().nth((x >> 8) as usize % model.len()).unwrap();
                let slot = free.pop().unwrap();
                let old = index.insert(&known, held(slot)).unwrap();
                assert_eq!(Some(old), model.insert(known, held(slot)));
                free.push(old.index);
            } else {
                let slot = free.pop().unwrap();
                let new = key(next);
                next += 1;
                assert_eq!(index.insert(&new, held(slot)), None);
                model.insert(new, held(slot));
            }
            assert_eq!(index.len(), model.len() as u64);
            if round % 1000 == 0 || full {
                for (key, held) in &model {
                    assert_eq!(index.get(key), Some(*held));
                }
                assert!(!index.contains(&key(u64::MAX - round)));
                let mut all: Vec<Held> = index.iter().collect();
                all.sort_unstable_by_key(|held| held.index);
                let mut expected: Vec<Held> = model.values().copied().collect();
                expected.sort_unstable_by_key(|held| held.index);
                assert_eq!(all, expected);
            }
            if full {
                longest_full = longest_full.max(index.shape().longest_run);
            }
        }
        assert!(next > 50_000, "{next} keys came and went");
        // 1,024 entries in 2,048 cells: a run of a hundred would mean the
        // hash or the removal is broken.
        assert!(longest_full > 0 && longest_full < 100, "{longest_full}");
        let (_, longest_walk) = index.looked();
        assert!(longest_walk < 200, "{longest_walk}");
    }

    /// Two tables hash the same keys differently: the seed is per open.
    #[test]
    fn the_seed_differs_between_tables() {
        let a = Index::new(1 << 16).unwrap();
        let b = Index::new(1 << 16).unwrap();
        let same = (0..64)
            .filter(|n| a.home(&key(*n)) == b.home(&key(*n)))
            .count();
        assert!(same < 8, "{same} of 64 keys in the same cell");
    }
}
