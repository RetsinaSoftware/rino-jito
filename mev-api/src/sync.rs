//! Atomics used by named cursor and control cells. Under `--cfg loom` they are
//! the model-checked ones so the production park/wake code runs in the model.

#[cfg(not(loom))]
pub(crate) use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};
#[cfg(loom)]
pub(crate) use loom::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};
