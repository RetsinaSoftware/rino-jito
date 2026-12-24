//! `mev-snapshot-fill`: reads the accounts of given owner programs out of
//! snapshot archives (pool cache design, part D).
//!
//! A module that keeps its pools in a cache file cannot learn from the feed
//! what existed before it subscribed. A snapshot archive has it. This crate
//! reads a full archive, an incremental one, or a full one and an
//! incremental one with the same base, as a stream: nothing is unpacked to
//! disk and no archive is held in memory.
//!
//! - [`archive`]: one archive. Its name, its file, and a scan that hands out
//!   every account record and ends in an error unless the archive was whole.
//! - [`collect`]: the accounts that pass a filter, each in its newest
//!   version across the archives.
//! - [`sums`]: the SHA-256 sums that the operator gives for archives.
//! - [`pace`]: what keeps the tool out of the validator's way.
//! - [`fill`]: answers the request of a module with a result file.
//! - [`stay`]: the tool that stays running and answers every request.
//!
//! The tool runs outside the validator, and nothing the validator is built
//! from depends on this crate.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[cfg(not(all(target_pointer_width = "64", target_endian = "little")))]
compile_error!("mev-snapshot-fill supports 64-bit little-endian targets only");

pub mod archive;
pub mod collect;
pub mod error;
pub mod fill;
pub mod pace;
pub mod stay;
pub mod sums;

pub use error::{Error, Problem};

/// A public key, as raw bytes.
pub type Pubkey = [u8; 32];

/// Parses a key or a hash in base 58.
pub fn parse_key(text: &str) -> Option<Pubkey> {
    let mut key = [0; 32];
    let len = bs58::decode(text).onto(&mut key[..]).ok()?;
    (len == key.len()).then_some(key)
}

/// A key or a hash in base 58.
pub fn key_text(key: &Pubkey) -> String {
    bs58::encode(key).into_string()
}
