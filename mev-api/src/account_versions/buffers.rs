//! Account data that a root or a purge displaced, kept for later writes.
//!
//! A root replaces the bases its banks wrote; a purge, after a root or a
//! discard, drops all versions of banks that are gone. Freeing their data
//! there touches memory all over the heap. Moving it here touches none of
//! it: the write that uses a buffer again would have touched a new one anyway.

use {
    super::{AccountState, Version, versions::trim},
    std::collections::{
        BTreeMap,
        btree_map::{Entry, OccupiedEntry},
    },
};

/// Bound on the buffers held, if the accounts are not bounded lower.
const MAX_BUFFERS: usize = 4_096;
/// Bound on the bytes allocated for them.
const MAX_BYTES: usize = 4 << 20;

/// Buffers by their size. Each is allocated for exactly the bytes it has, so
/// that data in a used one takes the same room as in a new one.
pub(super) struct Buffers {
    /// No list is empty.
    bins: BTreeMap<usize, Vec<Vec<u8>>>,
    count: usize,
    bytes: usize,
    /// How many buffers may make room, because as many found none. A bound
    /// reached with sizes that are no longer written would otherwise end all
    /// reuse. At most `count`.
    credits: usize,
    max_count: usize,
}

impl Buffers {
    pub(super) fn new(max_accounts: usize) -> Self {
        Self {
            bins: BTreeMap::new(),
            count: 0,
            bytes: 0,
            credits: 0,
            max_count: max_accounts.min(MAX_BUFFERS),
        }
    }

    /// Keeps the data of a version that is no longer held, if there is any.
    pub(super) fn keep_data(&mut self, version: Option<Version>) {
        if let Some(Version {
            state: AccountState::Present {
                data: Some(data), ..
            },
            ..
        }) = version
        {
            self.keep(data);
        }
    }

    /// Keeps a buffer, or frees it at once if it does not fit.
    pub(super) fn keep(&mut self, buffer: Vec<u8>) {
        let len = buffer.len();
        if len == 0 || len > MAX_BYTES || buffer.capacity() != len {
            return;
        }
        let bytes = self.bytes.saturating_add(len);
        if self.count >= self.max_count || bytes > MAX_BYTES {
            self.credits = self.credits.saturating_add(1).min(self.count);
            return;
        }
        self.bytes = bytes;
        self.count = self.count.saturating_add(1);
        self.bins.entry(len).or_default().push(buffer);
    }

    /// A copy of `data`, in a used buffer if there is one of its size. If
    /// not, at most one buffer makes room for another: a larger one first,
    /// as it makes more.
    pub(super) fn copy(&mut self, data: &[u8]) -> Vec<u8> {
        if self.count != 0 && !data.is_empty() {
            let buffer = match self.bins.entry(data.len()) {
                Entry::Occupied(bin) => pop(bin),
                Entry::Vacant(_) => None,
            };
            if let Some(mut buffer) = self.took(buffer) {
                // Nothing of the old data stays, and the room is exact.
                buffer.clear();
                buffer.extend_from_slice(data);
                return buffer;
            }
            if self.credits != 0 {
                self.credits = self.credits.saturating_sub(1);
                let buffer = self.bins.last_entry().and_then(pop);
                self.took(buffer);
            }
        }
        data.to_vec()
    }

    /// Accounts for a buffer that left its bin.
    fn took(&mut self, buffer: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let buffer = buffer?;
        self.count = self.count.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(buffer.capacity());
        self.credits = self.credits.min(self.count);
        Some(buffer)
    }

    /// `(buffers, bytes, credits)`.
    #[cfg(all(test, not(loom)))]
    pub(super) fn sizes(&self) -> (usize, usize, usize) {
        (self.count, self.bytes, self.credits)
    }

    /// Checks the bounds against what is really allocated.
    #[cfg(all(test, not(loom)))]
    #[allow(clippy::arithmetic_side_effects)]
    pub(super) fn audit(&self) {
        let (mut count, mut bytes) = (0, 0);
        for (len, bin) in &self.bins {
            assert!(!bin.is_empty(), "empty bin of {len}");
            assert!(bin.capacity() <= 4 * bin.len(), "room of the bin of {len}");
            for buffer in bin {
                assert_eq!((buffer.len(), buffer.capacity()), (*len, *len));
                count += 1;
                bytes += buffer.capacity();
            }
        }
        assert_eq!((self.count, self.bytes), (count, bytes));
        assert!(count <= self.max_count && count <= MAX_BUFFERS);
        assert!(bytes <= MAX_BYTES);
        assert!(self.credits <= count);
    }
}

/// Takes a buffer out of a bin, and the bin away with its last one.
fn pop(mut bin: OccupiedEntry<'_, usize, Vec<Vec<u8>>>) -> Option<Vec<u8>> {
    let buffers = bin.get_mut();
    let buffer = buffers.pop();
    trim(buffers);
    if buffers.is_empty() {
        bin.remove();
    }
    buffer
}
