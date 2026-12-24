//! Narrow access capabilities over shared memory.
//!
//! The ring, epoch and park code never touches memory directly. It is generic
//! over the traits here, and each trait grants exactly one capability:
//!
//! - [`WordRead`] / [`WordWrite`]: ring record bytes, as 8-byte-aligned words.
//!   Reads are relaxed atomic word loads into private memory; writes are atomic
//!   word stores. No reference to shared bytes is ever formed.
//! - [`Load64`] / [`Store64`] / [`Load32`] / [`Store32`]: one named cursor or
//!   control word at its declared width. A read-only role gets a `Load*` only,
//!   so it has no store capability; a writer gets a `Store*` only, so it cannot
//!   read back what it mirrored.
//!
//! The heap-backed implementations in this module drive unit tests, Miri,
//! property tests and the loom models. Mapped implementations over the sealed
//! memfds provide the same traits; on a read-only mapping they are responsible
//! for realising `load_seq_cst` with operations that are defined there.

use {
    crate::sync::{AtomicU32, AtomicU64, Ordering},
    core::sync::atomic::AtomicU64 as DataWord,
    std::sync::Arc,
};

/// Read capability over ring data words.
pub trait WordRead {
    /// Number of 8-byte words in the data area.
    fn word_len(&self) -> usize;

    /// Relaxed atomic load of one word; `None` when `index` is out of bounds.
    fn load_word(&self, index: usize) -> Option<u64>;

    /// Copies `dst.len()` words starting at `start` into private memory.
    /// Returns `false`, with `dst` unspecified, when the range is out of
    /// bounds.
    fn copy_out(&self, start: usize, dst: &mut [u64]) -> bool {
        let mut index = start;
        for slot in dst.iter_mut() {
            let Some(word) = self.load_word(index) else {
                return false;
            };
            *slot = word;
            let Some(next) = index.checked_add(1) else {
                return false;
            };
            index = next;
        }
        true
    }
}

/// Write capability over ring data words.
pub trait WordWrite {
    /// Number of 8-byte words in the data area.
    fn word_len(&self) -> usize;

    /// Atomic store of one word; `false` when `index` is out of bounds.
    fn store_word(&self, index: usize, value: u64) -> bool;

    /// Stores `src` starting at word `start`. Bounds are checked before the
    /// first store; returns `false` without writing when out of bounds.
    fn copy_in(&self, start: usize, src: &[u64]) -> bool {
        let Some(end) = start.checked_add(src.len()) else {
            return false;
        };
        if end > self.word_len() {
            return false;
        }
        let mut index = start;
        for word in src {
            if !self.store_word(index, *word) {
                return false;
            }
            index = index.saturating_add(1);
        }
        true
    }

    /// Stores the private bytes `src`, a whole number of words, as
    /// little-endian words starting at word `start`: bytes `8 * i .. 8 * i + 8`
    /// of `src` become word `start + i`. Bounds and the length are checked
    /// before the first store; returns `false` without writing when `src` is
    /// not a multiple of 8 bytes or the span is out of bounds.
    fn copy_in_bytes(&self, start: usize, src: &[u8]) -> bool {
        let (words, rest) = src.as_chunks::<8>();
        if !rest.is_empty() {
            return false;
        }
        let Some(end) = start.checked_add(words.len()) else {
            return false;
        };
        if end > self.word_len() {
            return false;
        }
        let mut index = start;
        for word in words {
            if !self.store_word(index, u64::from_le_bytes(*word)) {
                return false;
            }
            index = index.saturating_add(1);
        }
        true
    }

    /// Stores zero into `count` words starting at word `start`. Bounds are
    /// checked before the first store; returns `false` without writing when
    /// out of bounds.
    fn zero_words(&self, start: usize, count: usize) -> bool {
        let Some(end) = start.checked_add(count) else {
            return false;
        };
        if end > self.word_len() {
            return false;
        }
        (start..end).all(|index| self.store_word(index, 0))
    }
}

/// The span `start .. start + count` of an area of `words` words, as
/// `Some(())` only when it lies inside the area. The one bounds check of
/// every span copy: `start + count` may not overflow and may not pass
/// `words`; an empty span ending exactly at `words` is inside.
#[inline(always)]
fn span_fits(words: usize, start: usize, count: usize) -> Option<()> {
    let end = start.checked_add(count)?;
    (end <= words).then_some(())
}

/// Relaxed atomic loads of `dst.len()` words, starting at word `start` of the
/// area of `words` words at `base`, into private memory. Returns `false`
/// before any load when the span is not inside the area.
///
/// The one loop behind every data-area span read: [`HeapWordReader`] and the
/// read-only mapped data area both call it. Each shared word is reached only
/// by a raw pointer and read by one aligned `AtomicU64` relaxed load through
/// a receiver formed for that load alone; no reference or slice covers the
/// shared words, and nothing but the load touches them.
///
/// # Safety
/// For the duration of the call, `base` is aligned for `DataWord` and points
/// to `words` consecutive `DataWord` cells of one live allocation or mapping,
/// each valid for atomic loads (a read-only mapping is enough: a relaxed
/// 8-byte atomic load is defined there on the supported targets).
#[inline(always)]
pub(crate) unsafe fn load_span(
    base: *const DataWord,
    words: usize,
    start: usize,
    dst: &mut [u64],
) -> bool {
    if span_fits(words, start, dst.len()).is_none() {
        return false;
    }
    // SAFETY: `start <= start + dst.len() <= words`, so the result is inside
    // the area or one past its end, never beyond.
    let first = unsafe { base.add(start) };
    for (index, slot) in dst.iter_mut().enumerate() {
        // SAFETY: `index < dst.len()`, so `start + index < words`: the cell
        // is inside the area, aligned and valid for an atomic load.
        *slot = unsafe { (*first.add(index)).load(core::sync::atomic::Ordering::Relaxed) };
    }
    true
}

/// Relaxed atomic stores of `src`, starting at word `start` of the area of
/// `words` words at `base`. Returns `false` before any store when the span is
/// not inside the area; nothing is written then.
///
/// The one loop behind every data-area span write: [`HeapWordWriter`] and
/// the writable mapped data area both call it. Each shared word is reached
/// only by a raw pointer and written by one aligned `AtomicU64` relaxed store
/// through a receiver formed for that store alone; nothing is read back.
///
/// # Safety
/// For the duration of the call, `base` is aligned for `DataWord` and points
/// to `words` consecutive `DataWord` cells of one live allocation or mapping,
/// each valid for atomic stores.
#[inline(always)]
pub(crate) unsafe fn store_span(
    base: *const DataWord,
    words: usize,
    start: usize,
    src: &[u64],
) -> bool {
    if span_fits(words, start, src.len()).is_none() {
        return false;
    }
    // SAFETY: as in `load_span`.
    let first = unsafe { base.add(start) };
    for (index, word) in src.iter().enumerate() {
        // SAFETY: `index < src.len()`, so `start + index < words`: the cell
        // is inside the area, aligned and valid for an atomic store.
        unsafe { (*first.add(index)).store(*word, core::sync::atomic::Ordering::Relaxed) };
    }
    true
}

/// Relaxed atomic stores of the private bytes `src`, read as little-endian
/// words, starting at word `start` of the area of `words` words at `base`:
/// bytes `8 * i .. 8 * i + 8` of `src` become word `start + i`. Returns
/// `false` before any store when `src` is not a whole number of words or the
/// span is not inside the area.
///
/// `src` is private memory of the caller (a shared reference to bytes the
/// caller owns or borrows privately), never the area itself: it is read with
/// ordinary, possibly unaligned, 8-byte loads, which is why it may have any
/// alignment. Each destination word is written exactly as in [`store_span`].
///
/// # Safety
/// As for [`store_span`].
#[inline(always)]
pub(crate) unsafe fn store_byte_span(
    base: *const DataWord,
    words: usize,
    start: usize,
    src: &[u8],
) -> bool {
    let (chunks, rest) = src.as_chunks::<8>();
    if !rest.is_empty() || span_fits(words, start, chunks.len()).is_none() {
        return false;
    }
    // SAFETY: as in `load_span`.
    let first = unsafe { base.add(start) };
    for (index, chunk) in chunks.iter().enumerate() {
        // SAFETY: `index < chunks.len()`, so `start + index < words`: the
        // cell is inside the area, aligned and valid for an atomic store.
        unsafe {
            (*first.add(index)).store(
                u64::from_le_bytes(*chunk),
                core::sync::atomic::Ordering::Relaxed,
            )
        };
    }
    true
}

/// Relaxed atomic stores of zero into `count` words starting at word `start`
/// of the area of `words` words at `base`. Returns `false` before any store
/// when the span is not inside the area.
///
/// # Safety
/// As for [`store_span`].
#[inline(always)]
pub(crate) unsafe fn zero_span(
    base: *const DataWord,
    words: usize,
    start: usize,
    count: usize,
) -> bool {
    if span_fits(words, start, count).is_none() {
        return false;
    }
    // SAFETY: as in `load_span`.
    let first = unsafe { base.add(start) };
    for index in 0..count {
        // SAFETY: `index < count`, so `start + index < words`: the cell is
        // inside the area, aligned and valid for an atomic store.
        unsafe { (*first.add(index)).store(0, core::sync::atomic::Ordering::Relaxed) };
    }
    true
}

/// Load capability on a named 64-bit word.
///
/// `load_seq_cst` is a contract, not an instruction: the load must take part
/// in the single total order of `SeqCst` operations, so that of a store and a
/// later `load_seq_cst` in one thread and the mirrored pair in another, at
/// least one load observes the other thread's store. The park/wake protocol
/// depends on exactly that. Every implementation in this crate realises it
/// the same way, with [`seq_cst_load_barrier`] on both sides of the load,
/// because a plain `SeqCst` load is not guaranteed on a read-only mapping.
pub trait Load64 {
    fn load_seq_cst(&self) -> u64;
    fn load_relaxed(&self) -> u64;
}

/// The barrier that makes a load sequentially consistent. Shared by the heap
/// cells here and the mapped cells, and by the loom model, which checks the
/// protocol against this fence and not against its weaker `SeqCst` accesses.
#[inline(always)]
pub fn seq_cst_load_barrier() {
    crate::sync::fence(Ordering::SeqCst);
}

/// Store capability on a named 64-bit word.
pub trait Store64 {
    fn store_seq_cst(&self, value: u64);
    fn store_relaxed(&self, value: u64);
}

/// Load capability on a named 32-bit word. `load_seq_cst` has the contract
/// described on [`Load64`].
pub trait Load32 {
    fn load_seq_cst(&self) -> u32;
}

/// Store capability on a named 32-bit word.
pub trait Store32 {
    fn store_seq_cst(&self, value: u32);
}

impl<T: WordRead + ?Sized> WordRead for &T {
    fn word_len(&self) -> usize {
        (**self).word_len()
    }

    fn load_word(&self, index: usize) -> Option<u64> {
        (**self).load_word(index)
    }

    fn copy_out(&self, start: usize, dst: &mut [u64]) -> bool {
        (**self).copy_out(start, dst)
    }
}

impl<T: WordWrite + ?Sized> WordWrite for &T {
    fn word_len(&self) -> usize {
        (**self).word_len()
    }

    fn store_word(&self, index: usize, value: u64) -> bool {
        (**self).store_word(index, value)
    }

    fn copy_in(&self, start: usize, src: &[u64]) -> bool {
        (**self).copy_in(start, src)
    }

    fn copy_in_bytes(&self, start: usize, src: &[u8]) -> bool {
        (**self).copy_in_bytes(start, src)
    }

    fn zero_words(&self, start: usize, count: usize) -> bool {
        (**self).zero_words(start, count)
    }
}

impl<T: Load64 + ?Sized> Load64 for &T {
    fn load_seq_cst(&self) -> u64 {
        (**self).load_seq_cst()
    }

    fn load_relaxed(&self) -> u64 {
        (**self).load_relaxed()
    }
}

impl<T: Store64 + ?Sized> Store64 for &T {
    fn store_seq_cst(&self, value: u64) {
        (**self).store_seq_cst(value)
    }

    fn store_relaxed(&self, value: u64) {
        (**self).store_relaxed(value)
    }
}

impl<T: Load32 + ?Sized> Load32 for &T {
    fn load_seq_cst(&self) -> u32 {
        (**self).load_seq_cst()
    }
}

impl<T: Store32 + ?Sized> Store32 for &T {
    fn store_seq_cst(&self, value: u32) {
        (**self).store_seq_cst(value)
    }
}

/// Writer half of a heap-backed data area.
#[derive(Clone)]
pub struct HeapWordWriter(Arc<[DataWord]>);

/// Reader half of a heap-backed data area.
#[derive(Clone)]
pub struct HeapWordReader(Arc<[DataWord]>);

/// Allocates a zeroed heap data area of `words` 8-byte words.
pub fn heap_words(words: usize) -> (HeapWordWriter, HeapWordReader) {
    let cells: Arc<[DataWord]> = (0..words).map(|_| DataWord::new(0)).collect();
    (HeapWordWriter(Arc::clone(&cells)), HeapWordReader(cells))
}

impl WordWrite for HeapWordWriter {
    fn word_len(&self) -> usize {
        self.0.len()
    }

    fn store_word(&self, index: usize, value: u64) -> bool {
        match self.0.get(index) {
            Some(cell) => {
                cell.store(value, core::sync::atomic::Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    fn copy_in(&self, start: usize, src: &[u64]) -> bool {
        // SAFETY: the `Arc` keeps `self.0.len()` aligned cells alive for the
        // call; atomic stores through a shared pointer are what they allow.
        unsafe { store_span(self.0.as_ptr(), self.0.len(), start, src) }
    }

    fn copy_in_bytes(&self, start: usize, src: &[u8]) -> bool {
        // SAFETY: as in `copy_in`; `src` is the caller's private bytes, not
        // these cells.
        unsafe { store_byte_span(self.0.as_ptr(), self.0.len(), start, src) }
    }

    fn zero_words(&self, start: usize, count: usize) -> bool {
        // SAFETY: as in `copy_in`.
        unsafe { zero_span(self.0.as_ptr(), self.0.len(), start, count) }
    }
}

impl WordRead for HeapWordReader {
    fn word_len(&self) -> usize {
        self.0.len()
    }

    fn load_word(&self, index: usize) -> Option<u64> {
        self.0
            .get(index)
            .map(|cell| cell.load(core::sync::atomic::Ordering::Relaxed))
    }

    fn copy_out(&self, start: usize, dst: &mut [u64]) -> bool {
        // SAFETY: the `Arc` keeps `self.0.len()` aligned cells alive for the
        // call.
        unsafe { load_span(self.0.as_ptr(), self.0.len(), start, dst) }
    }
}

/// Store half of a heap-backed 64-bit cell.
#[derive(Clone)]
pub struct HeapStore64(Arc<AtomicU64>);

/// Load half of a heap-backed 64-bit cell.
#[derive(Clone)]
pub struct HeapLoad64(Arc<AtomicU64>);

/// Allocates a heap-backed 64-bit cell and splits it by capability.
pub fn heap_cell64(initial: u64) -> (HeapStore64, HeapLoad64) {
    let cell = Arc::new(AtomicU64::new(initial));
    (HeapStore64(Arc::clone(&cell)), HeapLoad64(cell))
}

impl Store64 for HeapStore64 {
    fn store_seq_cst(&self, value: u64) {
        self.0.store(value, Ordering::SeqCst)
    }

    fn store_relaxed(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed)
    }
}

impl Load64 for HeapLoad64 {
    fn load_seq_cst(&self) -> u64 {
        seq_cst_load_barrier();
        let value = self.0.load(Ordering::SeqCst);
        seq_cst_load_barrier();
        value
    }

    fn load_relaxed(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Store half of a heap-backed 32-bit cell.
#[derive(Clone)]
pub struct HeapStore32(Arc<AtomicU32>);

/// Load half of a heap-backed 32-bit cell.
#[derive(Clone)]
pub struct HeapLoad32(Arc<AtomicU32>);

/// Allocates a heap-backed 32-bit cell and splits it by capability.
pub fn heap_cell32(initial: u32) -> (HeapStore32, HeapLoad32) {
    let cell = Arc::new(AtomicU32::new(initial));
    (HeapStore32(Arc::clone(&cell)), HeapLoad32(cell))
}

impl Store32 for HeapStore32 {
    fn store_seq_cst(&self, value: u32) {
        self.0.store(value, Ordering::SeqCst)
    }
}

impl Load32 for HeapLoad32 {
    fn load_seq_cst(&self) -> u32 {
        seq_cst_load_barrier();
        let value = self.0.load(Ordering::SeqCst);
        seq_cst_load_barrier();
        value
    }
}

/// Test data area: a heap data area whose `store_word` can be told to refuse
/// one store. Only `store_word` is its own, so the span writes
/// ([`WordWrite::copy_in`], [`WordWrite::copy_in_bytes`],
/// [`WordWrite::zero_words`]) are the trait's defaults and every word they
/// write is one counted `store_word`.
#[cfg(all(test, not(loom)))]
#[derive(Clone)]
pub(crate) struct RefusingWords {
    words: HeapWordWriter,
    /// In-bounds stores still let through before one is refused; `None`
    /// when no refusal is pending.
    allowed: std::rc::Rc<core::cell::Cell<Option<u64>>>,
}

#[cfg(all(test, not(loom)))]
impl RefusingWords {
    pub(crate) fn new(words: HeapWordWriter) -> Self {
        Self {
            words,
            allowed: std::rc::Rc::default(),
        }
    }

    /// Lets `allowed` more in-bounds stores through and refuses the one
    /// after them, once: the stores after the refused one succeed again.
    pub(crate) fn refuse_after(&self, allowed: u64) {
        self.allowed.set(Some(allowed));
    }

    /// Withdraws a refusal that has not happened yet. Returns whether there
    /// was one, that is whether fewer stores were made than it allowed.
    pub(crate) fn disarm(&self) -> bool {
        self.allowed.take().is_some()
    }
}

#[cfg(all(test, not(loom)))]
impl WordWrite for RefusingWords {
    fn word_len(&self) -> usize {
        self.words.word_len()
    }

    fn store_word(&self, index: usize, value: u64) -> bool {
        if index >= self.words.word_len() {
            return false;
        }
        match self.allowed.get() {
            Some(0) => {
                self.allowed.set(None);
                return false;
            }
            Some(allowed) => self.allowed.set(Some(allowed.saturating_sub(1))),
            None => {}
        }
        self.words.store_word(index, value)
    }
}

#[cfg(all(test, not(loom)))]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    #[test]
    fn refusing_words_refuse_exactly_the_chosen_store() {
        let (writer, reader) = heap_words(8);
        let words = RefusingWords::new(writer);
        // A span write is one store per word: the third is refused, the
        // two before it are in the area.
        words.refuse_after(2);
        assert!(!words.copy_in(1, &[7, 8, 9, 10]));
        assert_eq!(
            [1, 2, 3, 4].map(|index| reader.load_word(index)),
            [Some(7), Some(8), Some(0), Some(0)]
        );
        // Once: the same write goes through now.
        assert!(!words.disarm());
        assert!(words.copy_in(1, &[7, 8, 9, 10]));
        assert_eq!(reader.load_word(4), Some(10));
        // An out-of-bounds store is refused by the bounds, not counted.
        words.refuse_after(0);
        assert!(!words.store_word(8, 1));
        assert!(!words.zero_words(1, 2));
        assert!(words.copy_in_bytes(1, &[0xAB; 16]));
        // A refusal that was not reached can be withdrawn.
        words.refuse_after(5);
        assert!(words.zero_words(0, 5));
        assert!(words.disarm());
        assert!(words.zero_words(0, 8));
    }

    #[test]
    fn heap_words_bounds_are_checked_before_any_store() {
        let (writer, reader) = heap_words(4);
        assert_eq!(writer.word_len(), 4);
        assert_eq!(reader.word_len(), 4);
        assert!(!writer.copy_in(3, &[7, 8]));
        assert!(!writer.copy_in(usize::MAX, &[7]));
        assert!(!writer.store_word(4, 1));
        assert_eq!(reader.load_word(3), Some(0));
        assert_eq!(reader.load_word(4), None);

        assert!(writer.copy_in(2, &[7, 8]));
        let mut out = [0u64; 2];
        assert!(reader.copy_out(2, &mut out));
        assert_eq!(out, [7, 8]);
        assert!(!reader.copy_out(3, &mut out));
        assert!(!reader.copy_out(usize::MAX, &mut out));
    }

    #[test]
    fn heap_spans_check_bounds_once_including_edges() {
        let (writer, reader) = heap_words(6);
        // Empty spans up to and including the end; past it, or overflowing.
        assert!(writer.copy_in(6, &[]));
        assert!(!writer.copy_in(7, &[]));
        assert!(reader.copy_out(6, &mut []));
        assert!(!reader.copy_out(7, &mut []));
        assert!(!reader.copy_out(usize::MAX, &mut []));

        // Exact subranges.
        assert!(writer.copy_in(0, &[1]));
        assert!(writer.copy_in(2, &[2, 3]));
        assert!(writer.copy_in(5, &[4]));
        let mut all = [0u64; 6];
        assert!(reader.copy_out(0, &mut all));
        assert_eq!(all, [1, 0, 2, 3, 0, 4]);
        let mut two = [0u64; 2];
        assert!(reader.copy_out(4, &mut two));
        assert_eq!(two, [0, 4]);

        // Rejected spans touch neither side.
        assert!(!writer.copy_in(5, &[9, 9]));
        assert!(!writer.copy_in(usize::MAX - 1, &[9, 9, 9]));
        assert!(!writer.copy_in(0, &[9; 7]));
        assert!(reader.copy_out(0, &mut all));
        assert_eq!(all, [1, 0, 2, 3, 0, 4]);
        let mut kept = [0xAAu64; 2];
        assert!(!reader.copy_out(5, &mut kept));
        assert!(!reader.copy_out(usize::MAX - 1, &mut [0u64; 3]));
        assert_eq!(kept, [0xAA; 2]);

        // An empty area.
        let (writer, reader) = heap_words(0);
        assert!(writer.copy_in(0, &[]));
        assert!(!writer.copy_in(0, &[1]));
        assert!(reader.copy_out(0, &mut []));
        assert!(!reader.copy_out(1, &mut []));
    }

    /// The byte-source and zero spans, through the heap override (the shared
    /// raw loops) and through the trait defaults of a backend that only has
    /// `store_word`: same bounds, same little-endian words, nothing written
    /// on refusal.
    #[test]
    fn byte_and_zero_spans_match_between_override_and_default() {
        struct Plain(HeapWordWriter);
        impl WordWrite for Plain {
            fn word_len(&self) -> usize {
                self.0.word_len()
            }
            fn store_word(&self, index: usize, value: u64) -> bool {
                self.0.store_word(index, value)
            }
        }
        let bytes: Vec<u8> = (1..=24u8).collect();
        let (heap, heap_reader) = heap_words(6);
        let (inner, plain_reader) = heap_words(6);
        let plain = Plain(inner);
        let writers: [&dyn WordWrite; 2] = [&heap, &plain];
        for writer in writers {
            assert!(writer.copy_in(0, &[u64::MAX; 6]));
            // Not a whole number of words, out of range, overflowing.
            assert!(!writer.copy_in_bytes(0, &bytes[..7]));
            assert!(!writer.copy_in_bytes(0, &bytes[..9]));
            assert!(!writer.copy_in_bytes(4, &bytes));
            assert!(!writer.copy_in_bytes(usize::MAX, &bytes[..8]));
            assert!(!writer.zero_words(5, 2));
            assert!(!writer.zero_words(usize::MAX, 1));
            // Empty spans up to the end.
            assert!(writer.copy_in_bytes(6, &[]));
            assert!(writer.zero_words(6, 0));
            assert!(!writer.zero_words(7, 0));
            // In range: three words of bytes at 1, a zero word at 5.
            assert!(writer.copy_in_bytes(1, &bytes));
            assert!(writer.zero_words(5, 1));
        }
        for reader in [&heap_reader, &plain_reader] {
            let mut out = [0u64; 6];
            assert!(reader.copy_out(0, &mut out));
            assert_eq!(
                out,
                [
                    u64::MAX,
                    0x0807_0605_0403_0201,
                    0x100F_0E0D_0C0B_0A09,
                    0x1817_1615_1413_1211,
                    u64::MAX,
                    0,
                ]
            );
        }
        // Forwarding through `&T` reaches the override.
        let by_ref = &&heap;
        assert!(by_ref.copy_in_bytes(0, &[0xFF; 8]));
        assert!(by_ref.zero_words(4, 1));
        assert_eq!(heap_reader.load_word(0), Some(u64::MAX));
        assert_eq!(heap_reader.load_word(4), Some(0));
        // Unaligned private source bytes are fine.
        let unaligned = &bytes[1..17];
        assert!(heap.copy_in_bytes(2, unaligned));
        assert_eq!(heap_reader.load_word(2), Some(0x0908_0706_0504_0302));
    }

    #[test]
    fn default_copy_paths_match_overrides() {
        struct Plain<T>(T);
        impl WordRead for Plain<HeapWordReader> {
            fn word_len(&self) -> usize {
                self.0.word_len()
            }
            fn load_word(&self, index: usize) -> Option<u64> {
                self.0.load_word(index)
            }
        }
        impl WordWrite for Plain<HeapWordWriter> {
            fn word_len(&self) -> usize {
                self.0.word_len()
            }
            fn store_word(&self, index: usize, value: u64) -> bool {
                self.0.store_word(index, value)
            }
        }
        let (writer, reader) = heap_words(4);
        let (writer, reader) = (Plain(writer), Plain(reader));
        assert!(!writer.copy_in(3, &[1, 2]));
        assert_eq!(reader.load_word(3), Some(0));
        assert!(writer.copy_in(1, &[1, 2, 3]));
        let mut out = [0u64; 3];
        assert!(reader.copy_out(1, &mut out));
        assert_eq!(out, [1, 2, 3]);
        assert!(!reader.copy_out(2, &mut out));
    }

    #[test]
    fn cells_split_by_capability() {
        let (store, load) = heap_cell64(5);
        assert_eq!(load.load_seq_cst(), 5);
        store.store_seq_cst(6);
        assert_eq!(load.load_relaxed(), 6);
        store.store_relaxed(7);
        fn through_ref<L: Load64>(cell: L) -> u64 {
            cell.load_seq_cst()
        }
        assert_eq!(through_ref(&load), 7);

        let (store, load) = heap_cell32(1);
        assert_eq!(load.load_seq_cst(), 1);
        store.store_seq_cst(2);
        assert_eq!(load.load_seq_cst(), 2);
    }
}
