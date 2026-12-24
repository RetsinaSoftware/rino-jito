//! `mev-pool-cache`: what a module author needs to keep the set of pools
//! of a module across a replacement, a crash or the loss of its validator
//! (pool cache design, parts A and C).
//!
//! - [`mod@file`]: the cache file. Raw account bytes by key in a file on
//!   tmpfs, one writer, safe against the writer being ended at any point.
//! - [`start`]: the start of a module with such a file: what the feed
//!   covers, what to ask the validator for, whether the gap is closed, and
//!   how far the file's "last complete rooted slot" may move.
//! - [`fill`]: the request and the result file by which the fill tool gives
//!   a module the accounts of a snapshot archive (part D).
//! - [`intake`]: the module's side of that: asks, waits, checks, and hands
//!   out the entries in small batches.
//!
//! The library knows no program, no pool format and nothing of the
//! validator's host. The module decides what an entry is. The validator
//! does not depend on this crate and never opens the file.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[cfg(not(all(target_pointer_width = "64", target_endian = "little")))]
compile_error!("mev-pool-cache supports 64-bit little-endian targets only");

pub mod file;
pub mod fill;
mod index;
pub mod intake;
pub mod start;

pub use file::Pubkey;
