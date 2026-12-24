//! The thread that reads the recording ahead of the replay, so that a
//! slow read of a file does not hold up a record.

use {
    crate::order::{Item, Ordered, What},
    mev_feed_file::read::Reader,
    std::{
        collections::VecDeque,
        sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
        thread::JoinHandle,
    },
};

/// Items read ahead of the replay, at most.
const ITEMS: usize = 8192;
/// Bytes of their payloads, at most. One longer than this goes alone. What
/// [`Ordered`] holds to bring the rings into one order comes on top.
pub(crate) const BYTES: usize = 64 << 20;

pub(crate) type Read = Result<Option<Item>, String>;

#[derive(Debug, Default)]
struct Queue {
    items: VecDeque<Read>,
    bytes: usize,
    /// The replay wants no more.
    closed: bool,
}

#[derive(Debug, Default)]
struct Shared {
    queue: Mutex<Queue>,
    /// Something was put in, or taken out, or it was closed.
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, queue: MutexGuard<'a, Queue>) -> MutexGuard<'a, Queue> {
        self.changed
            .wait(queue)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for room. False if there is no one to take it any more.
    fn put(&self, item: Read, most: usize) -> bool {
        let len = len_of(&item);
        let mut queue = self.lock();
        while !queue.closed
            && !queue.items.is_empty()
            && (queue.items.len() >= ITEMS || queue.bytes.saturating_add(len) > most)
        {
            queue = self.wait(queue);
        }
        if queue.closed {
            return false;
        }
        queue.bytes = queue.bytes.saturating_add(len);
        queue.items.push_back(item);
        self.changed.notify_all();
        true
    }
}

fn len_of(item: &Read) -> usize {
    match item {
        Ok(Some(Item {
            what: What::Record { payload, .. },
            ..
        })) => payload.len(),
        _ => 0,
    }
}

pub(crate) struct ReadAhead {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl ReadAhead {
    /// Reads at most `most` bytes of payloads ahead.
    pub(crate) fn begin(reader: Reader, most: usize) -> std::io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let to = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("mevReplayRead".to_string())
            .spawn(move || {
                let end = End(&to);
                let mut ordered = Ordered::new(reader);
                loop {
                    let item = ordered.next_item().map_err(|error| error.to_string());
                    let last = !matches!(item, Ok(Some(_)));
                    if !end.0.put(item, most) || last {
                        return;
                    }
                }
            })?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// The next item; `None` at the end.
    pub(crate) fn next(&self) -> Read {
        let mut queue = self.shared.lock();
        loop {
            if let Some(item) = queue.items.pop_front() {
                queue.bytes = queue.bytes.saturating_sub(len_of(&item));
                self.shared.changed.notify_all();
                return item;
            }
            if queue.closed {
                return Err("the reading thread is gone".to_string());
            }
            queue = self.shared.wait(queue);
        }
    }

    /// How many items are waiting, and the bytes of their payloads.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> (usize, usize) {
        let queue = self.shared.lock();
        (queue.items.len(), queue.bytes)
    }
}

/// Closes the queue when the thread ends, however it does.
struct End<'a>(&'a Shared);

impl Drop for End<'_> {
    fn drop(&mut self) {
        self.0.lock().closed = true;
        self.0.changed.notify_all();
    }
}

impl Drop for ReadAhead {
    fn drop(&mut self) {
        drop(End(&self.shared));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
