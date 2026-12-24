//! `mev-feed-replay`: takes the validator's place towards `mev-runner` and
//! plays a recording made by `mev-feed-recorder`.
//!
//! Shared memory, control socket, subscription and query channel are the
//! validator's own code (`mev-host`). The records come from the recording,
//! each on its ring and in the order it was published, at the distances of
//! then or as fast as the module takes them. `GetBanks` and `GetAccounts`
//! are answered from a start file and the recorded writes.
//!
//! How to use it, and what it cannot do, is in `docs/mev/OPERATOR.md`,
//! "Replay a recording".
//!
//! - [`order`]: the records in the order of their publication.
//! - [`scan`]: one pass ahead; whether the start file fits.
//! - [`model`]: banks and accounts as of any moment of the recording.
//! - [`make`]: a start file from a recording.
//! - [`select`]: a subscription narrower than the recorded one.
//! - [`answers`]: what the host asks for the query channel and the status.
//! - [`replay`]: the replay itself.
//! - [`numbers`]: whether every `commit_seq` is accounted for.
//! - [`rings`]: what each ring of a recording carried, lost and held.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod ahead;
pub mod answers;
pub mod files;
pub mod make;
pub mod model;
pub mod numbers;
pub mod order;
pub mod replay;
pub mod rings;
pub mod scan;
pub mod select;
#[cfg(test)]
mod tests;

use mev_api::{
    layout::{FIRST_POOL_RING, RING_STANDALONE_STORES},
    wire::{KIND_BANKS_REPLY, KIND_CHANGED_REPLY, KIND_DESHRED_WIRE_TX, KIND_QUERY_REPLY},
};

/// Whether `ring`, which has a record of `kind`, is the ring of the
/// replies: it comes after the last pool ring.
fn is_reply_ring(ring: u32, kind: u16) -> bool {
    ring >= FIRST_POOL_RING
        && matches!(
            kind,
            KIND_QUERY_REPLY | KIND_BANKS_REPLY | KIND_CHANGED_REPLY
        )
}

/// Whether records lost on `ring`, where one of `kind` came next, can have
/// been writes of accounts.
fn is_account_ring(ring: u32, kind: u16) -> bool {
    ring == RING_STANDALONE_STORES
        || (ring >= FIRST_POOL_RING && !is_reply_ring(ring, kind) && kind != KIND_DESHRED_WIRE_TX)
}
