//! The recorder's line in the log.

use {crate::tape::Shared, std::sync::atomic::Ordering};

/// The levels the other module of this repository uses.
pub const LOG_ERROR: u32 = 0;
pub const LOG_WARN: u32 = 1;
pub const LOG_INFO: u32 = 2;

impl Shared {
    /// Totals since the start.
    pub fn line(&self) -> String {
        let get = |word: &std::sync::atomic::AtomicU64| word.load(Ordering::Relaxed);
        format!(
            "recorder: recording={} taken={} dropped={} drop_episodes={} written={} \
             written_bytes={} write_errors={} buffer_blocks={} queued_blocks={} keys_read={} \
             marks={}",
            u8::from(!self.stopped.load(Ordering::Relaxed)),
            get(&self.taken),
            get(&self.dropped),
            get(&self.episodes),
            get(&self.written_records),
            get(&self.written_bytes),
            get(&self.write_errors),
            get(&self.blocks),
            get(&self.queued),
            get(&self.keys_read),
            get(&self.marks),
        )
    }
}
