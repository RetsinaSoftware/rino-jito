//! Validator side of the out-of-process MEV module (design sections 3, 4.4 to
//! 4.6, 5.5, 8, 19 and 20). No dependency on the runtime or on core.
//!
//! - [`Host`] owns region V, the ring producers, the claim table, the session
//!   pointer and the global `commit_seq`. It is created once at validator
//!   start; the control socket is opened separately by
//!   [`Host::start_accepting`], after startup replay.
//! - [`Publisher`] is one thread's context: a pool ring it owns outright,
//!   its wake budget (used on every ring it publishes to) and its statistics
//!   slot. [`Publisher::tap`] pins the session and the filter for one tap,
//!   [`Publisher::standalone`] does the same for a standalone store, and
//!   [`Publisher::bank_event`] publishes on ring 3 with a bounded try-lock.
//! - The `mevSession` thread serves the control socket (handshake, Subscribe,
//!   liveness, detach, retirement); the `mevStatus` thread performs deferred
//!   wakes, mirrors counters, publishes `BANK_STATUS`, enforces the wake
//!   budgets and reports metrics. Each publisher enforces its own thread's
//!   tap-share budget (with service windows, `mevStatus` does) and posts a
//!   detach request, with its cause, to the session it charged.
//! - [`enabled`] is the hook gate: one relaxed load and a branch.
//!   [`configured`] is the process flag that worker thread starts check.
//!
//! Feed-only: the inject and query rings of a session are never read here and
//! rings 1 and K are left untaken for the work package that serves them.
//!
//! Supported on Linux with glibc only (sealed memfds, futexes and
//! `renameat2`); elsewhere [`Host::new`] reports `Unsupported`.
//!
//! Everything here is panic-free by construction (design 3.1) and contains no
//! unsafe code.
#![forbid(unsafe_code)]
// Nothing of this is built for a Loom model: `tests/epoch_loom.rs` takes the
// source files it checks.
#![cfg(not(loom))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod config;

pub use config::{
    DEFAULT_MAX_UNRELEASED_SESSIONS, HostConfig, HostError, IdentitySource, MAX_STATUS_PERIOD_NS,
    MIN_FEED_RECORD_BYTES, StatusClock, Timing, check_feed_record_floor, check_status_period,
};

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod control;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod detach;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod epoch;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod filter;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod global;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod host;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod inject;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod operator_log;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod publisher;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod query;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod quota;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod service;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod session;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod stats;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod tap_share;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod teardown;

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod attach_tests;

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]
mod tap_share_fixtures;

#[cfg(all(
    test,
    target_os = "linux",
    target_env = "gnu",
    feature = "dev-context-only-utils"
))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod hold_tests;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub use {
    config::{ExcludedUrl, ExcludedUrlSlot},
    filter::{Filter, FilterError, MAX_PROBES},
    global::{
        ServiceRefusal, active_session_gate_capable, configured, deshred_wanted, enabled,
        global_host, install, install_if_vacant, install_service, install_service_checked, origin,
        service_installable, set_origin, store_url_unless_installed, thread_start, uninstall,
        uninstall_if, uninstall_service, with_active_filter, with_publisher,
    },
    host::{EventOutcome, Host, HostStatus, StatusSource, monotonic_ns},
    inject::{
        DEFAULT_ACCOUNT_IN_USE_RETRIES, DEFAULT_ACCOUNT_IN_USE_RETRY_DELAY_NS,
        DEFAULT_BAD_REQUEST_DETACH_THRESHOLD, DEFAULT_BAD_REQUEST_WINDOW_NS,
        DEFAULT_INJECT_PARK_TIMEOUT_NS, DEFAULT_MAX_INJECTS_PER_SLOT, DecodedInjectBatch,
        DecodedTxSummary, InjectExecuteArgs, InjectExecutionResult, InjectLimits, InjectSource,
        InjectTotals, NUM_REQUEST_STATUSES, ORIGIN_MEV_INJECT,
    },
    publisher::{
        FeedReservation, PostStore, Publish, Publisher, Standalone, StandaloneBatch,
        StandaloneOutcome, Tap,
    },
    query::{
        AccountsAnswer, AccountsRead, BankList, BankListEntry, ChangedAccount, ChangedAnswer,
        ChangedBank, ChangedRead, ChangedState, QueriedAccount, QueryLimits, QuerySource,
        QueryTotals,
    },
    service::LATE_TICK_NS,
    stats::FeedTotals,
};
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub use {
    host::ServiceWindowCapability,
    publisher::{TxTap, TxWindowCheckpoint, TxWindowTransition},
};
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    feature = "dev-context-only-utils"
))]
pub use {
    host::{RingHold, ServiceAssessment, stall_next_status_start},
    publisher::TxWindowCharge,
    service::FeedSample,
};

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
mod unsupported;
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub use unsupported::{Host, configured, deshred_wanted, enabled};
