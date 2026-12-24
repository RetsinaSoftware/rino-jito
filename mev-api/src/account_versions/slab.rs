//! Values under stable handles.

/// Entries of one allocation.
const CHUNK: usize = 256;

enum Entry<T> {
    Used(T),
    /// The next free entry, if any.
    Free(Option<usize>),
}

/// Values that never move: room is made one chunk at a time, so no insertion
/// copies what is held. The handle of a removed value is used again.
pub(super) struct Slab<T> {
    /// All full but the last, and none grows past its first allocation.
    chunks: Vec<Vec<Entry<T>>>,
    free: Option<usize>,
    len: usize,
}

impl<T> Slab<T> {
    pub(super) fn new() -> Self {
        Self {
            chunks: Vec::new(),
            free: None,
            len: 0,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn get(&self, handle: usize) -> Option<&T> {
        let chunk = self.chunks.get(handle.checked_div(CHUNK)?)?;
        match chunk.get(handle.checked_rem(CHUNK)?)? {
            Entry::Used(value) => Some(value),
            Entry::Free(_) => None,
        }
    }

    pub(super) fn get_mut(&mut self, handle: usize) -> Option<&mut T> {
        match self.entry_mut(handle)? {
            Entry::Used(value) => Some(value),
            Entry::Free(_) => None,
        }
    }

    fn entry_mut(&mut self, handle: usize) -> Option<&mut Entry<T>> {
        let chunk = self.chunks.get_mut(handle.checked_div(CHUNK)?)?;
        chunk.get_mut(handle.checked_rem(CHUNK)?)
    }

    pub(super) fn insert(&mut self, value: T) -> usize {
        self.len = self.len.saturating_add(1);
        if let Some(handle) = self.free
            && let Some(entry) = self.entry_mut(handle)
            && let Entry::Free(next) = *entry
        {
            *entry = Entry::Used(value);
            self.free = next;
            return handle;
        }
        let chunks = self.chunks.len();
        if let Some(chunk) = self.chunks.last_mut()
            && chunk.len() < CHUNK
        {
            let first = chunks.saturating_sub(1).saturating_mul(CHUNK);
            let handle = first.saturating_add(chunk.len());
            chunk.push(Entry::Used(value));
            return handle;
        }
        let mut chunk = Vec::with_capacity(CHUNK);
        chunk.push(Entry::Used(value));
        self.chunks.push(chunk);
        chunks.saturating_mul(CHUNK)
    }

    pub(super) fn remove(&mut self, handle: usize) -> Option<T> {
        let next = self.free;
        let entry = self.entry_mut(handle)?;
        if matches!(entry, Entry::Free(_)) {
            return None;
        }
        let Entry::Used(value) = core::mem::replace(entry, Entry::Free(next)) else {
            return None;
        };
        self.free = Some(handle);
        self.len = self.len.saturating_sub(1);
        Some(value)
    }

    /// Entries made so far, used or free.
    pub(super) fn entries(&self) -> usize {
        self.chunks
            .iter()
            .fold(0usize, |acc, chunk| acc.saturating_add(chunk.len()))
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn iter(&self) -> impl Iterator<Item = (usize, &T)> {
        (0..self.entries()).filter_map(|handle| Some((handle, self.get(handle)?)))
    }
}
