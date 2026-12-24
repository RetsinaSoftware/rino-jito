//! Shared-memory protocol between the validator and the out-of-process MEV
//! module runner. See `docs/mev/DESIGN.md`; section 15 is authoritative for
//! byte-level details.
//!
//! Everything in this crate that the validator calls is panic-free by
//! construction: failures are `Result`s that end in "drop the record" or
//! "detach the session".
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(not(all(target_pointer_width = "64", target_endian = "little")))]
compile_error!("mev-api supports 64-bit little-endian targets only");

pub mod access;
pub mod account_versions;
pub mod bank_tree;
pub mod epoch;
#[cfg(all(test, not(loom)))]
mod frozen;
#[cfg(all(target_os = "linux", not(loom)))]
pub mod futex;
#[cfg(all(target_os = "linux", target_env = "gnu", not(loom)))]
pub mod join;
pub mod layout;
pub mod park;
pub mod ring;
#[cfg(all(target_os = "linux", not(loom)))]
pub mod shm;
mod sync;
// `macro_use`: the layout macros of `wire` also declare the control frames.
#[macro_use]
pub mod wire;
#[cfg(not(loom))]
pub mod abi;
pub mod control;
