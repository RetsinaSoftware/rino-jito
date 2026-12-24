//! The windowed sampler's schedule, replayed from its cold transition log
//! (`mev_host::TxWindowTransition`). Shared by the `mev_tx_commit` benchmark
//! and `mev_tests::service_window_cost`, which has its tests (the benchmark
//! has no test harness). Never in a timed loop.
//!
//! A transition begins a phase of one service epoch, sampled or exact. An
//! epoch is timed exactly only where its transition says so: that is the one
//! mark of it, and everything else follows from the ordinals.
//!
//! - Sampled: the call at `r = ordinal - attached_at` is exact for `r < 64`,
//!   and otherwise in block `j = (r - 64) / 64` with lifetime draw
//!   `draws_at + j`.
//! - Exact: every call has weight 1 and no draw is taken.
//!
//! Epochs only grow along the log. The same epoch appears again only where
//! the mode changes: the first entry after a check is still admitted as the
//! check's last one left the sampler, and a session that replaces another in
//! mid-epoch may be timed differently. (A replacement can also begin the same
//! epoch again in the same mode; neither user of this module replaces its
//! session, so that is refused.)

/// Exactly timed attached calls at the start of every sampled phase.
pub const EXACT_PER_EPOCH: u64 = 64;

/// One entry of the transition log, copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    pub epoch: u64,
    /// The lifetime attached ordinal at the observation: the ordinal the
    /// observing entry takes if it attaches.
    pub attached_at: u64,
    /// Draws taken before the observation.
    pub draws_at: u64,
    /// Every call of the phase is timed, at weight 1.
    pub exact: bool,
}

/// The whole transition log of this thread's publisher, copied out (the
/// host returns a borrow of the publisher).
pub fn copy_log() -> Option<Vec<Transition>> {
    mev_host::with_publisher(|publisher| {
        publisher
            .tx_window_log()
            .iter()
            .map(|entry| Transition {
                epoch: entry.epoch,
                attached_at: entry.attached_at,
                draws_at: entry.draws_at,
                exact: entry.exact,
            })
            .collect()
    })
}

/// What a windowed call was charged as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CallKind {
    Unsampled = 0,
    Exact = 1,
    Weighted = 2,
}

/// The draw block a call is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    /// Its lifetime draw.
    pub draw: u64,
    pub position: u8,
    pub first_ordinal: u64,
}

impl Transition {
    /// Draw blocks entered after `r` attached calls of this phase.
    fn blocks_entered(&self, r: u64) -> u64 {
        if self.exact {
            return 0;
        }
        r.saturating_sub(EXACT_PER_EPOCH).div_ceil(64)
    }

    /// Block `j` of this phase, drawn under `seed`.
    fn block(&self, seed: u64, j: u64) -> Block {
        let draw = self.draws_at.wrapping_add(j);
        Block {
            draw,
            position: mev_host::Publisher::tx_sample_position(seed, draw),
            first_ordinal: self
                .attached_at
                .wrapping_add(EXACT_PER_EPOCH)
                .wrapping_add(j.wrapping_mul(64)),
        }
    }

    /// The sampler's state after `r` attached calls of this phase:
    /// `(exact_used, draws, block)`, the last only past the exact span. An
    /// exact phase re-enters at every call, so its count never passes 1.
    pub fn state_after(&self, seed: u64, r: u64) -> (u8, u64, Option<Block>) {
        let span = if self.exact { 1 } else { EXACT_PER_EPOCH };
        let entered = self.blocks_entered(r);
        (
            r.min(span) as u8,
            self.draws_at.wrapping_add(entered),
            entered.checked_sub(1).map(|j| self.block(seed, j)),
        )
    }

    /// How the call of lifetime ordinal `ordinal` was charged, and its block
    /// if it drew or could have.
    pub fn kind(&self, seed: u64, ordinal: u64) -> (CallKind, Option<Block>) {
        let r = ordinal.wrapping_sub(self.attached_at);
        if self.exact || r < EXACT_PER_EPOCH {
            return (CallKind::Exact, None);
        }
        let block = self.block(seed, (r - EXACT_PER_EPOCH) / 64);
        let kind = if (r - EXACT_PER_EPOCH) % 64 == u64::from(block.position) {
            CallKind::Weighted
        } else {
            CallKind::Unsampled
        };
        (kind, Some(block))
    }
}

/// What is wrong with `log` as a run of one sampler: the epochs and ordinals
/// in order, and each phase's draws the blocks its calls entered.
pub fn check_log(log: &[Transition]) -> Vec<String> {
    let mut wrong = Vec::new();
    for pair in log.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        let mode_changed = b.epoch == a.epoch && b.exact != a.exact;
        if !(b.epoch > a.epoch || mode_changed) || b.attached_at < a.attached_at {
            wrong.push(format!(
                "the transition log is not monotone: {a:?} then {b:?}"
            ));
            continue;
        }
        // The draws a phase took are its entered blocks: the next
        // transition's draw count follows from the ordinals alone.
        let want = a
            .draws_at
            .wrapping_add(a.blocks_entered(b.attached_at - a.attached_at));
        if b.draws_at != want {
            wrong.push(format!(
                "transition {b:?}: draws_at {} where epoch {} ({}) entered blocks up to {want}",
                b.draws_at,
                a.epoch,
                if a.exact { "exact" } else { "sampled" },
            ));
        }
    }
    wrong
}
