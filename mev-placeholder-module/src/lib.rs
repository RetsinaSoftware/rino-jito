//! `mev-placeholder-module`: the placeholder out-of-process MEV module
//! (design 7). Built as a `cdylib` for `mev-runner --module` and as an
//! `rlib` for tests.
//!
//! It subscribes from its configuration, counts records by kind, keeps a
//! fork-aware mirror ([`mev_api::bank_tree::BankTree`] and
//! [`mev_api::account_versions::AccountVersions`]) and counts per-bank
//! ordering violations, which must stay 0. A loss or an incomplete write
//! marks the state untrusted until it is read again with `GetBanks` and
//! `GetAccounts`; see [`mirror`] for when it asks. A reporter thread logs
//! the counters, LOSS by scope and a latency histogram (`publish_ns` to
//! callback entry, before any fault delay) every `stats_secs`, also when no
//! record arrives; see [`stats`].
//!
//! # Configuration
//!
//! `key=value` lines, given to the runner as `--set key=value`. Unknown
//! keys and malformed values fail `mev_create` (the runner exits 4).
//!
//! | key | value | default |
//! |---|---|---|
//! | `owners` | owner programs to subscribe: comma-separated keys, at most 256 | none |
//! | `accounts` | accounts to subscribe: comma-separated keys, at most 65,536 | none |
//! | `full_write_set` | `0` or `1`: subscription flag `FULL_WRITE_SET` | `0` |
//! | `want_deshred` | `0` or `1`: subscription flag `WANT_DESHRED` | `0` |
//! | `max_account_bytes` | decimal `u32`; may only lower the validator's limit | `4294967295` |
//! | `stats_secs` | decimal `u64`: report period; `0` starts no reporter | `10` |
//! | `burn_us` | decimal `u64`: busy time per callback | `0` |
//! | `hang_after` | decimal `u64`: callbacks served before every later one blocks | off |
//! | `echo_inject` | `0` or `1`; see [`echo`] | `0` |
//! | `echo_amount_base` | decimal `u64`: request `id` transfers `base + id` lamports | `0` |
//! | `changed_back` | decimal `u64`: ask `GetChangedAccounts` from this many slots below the root | off |
//! | `cache` | path of the cache file of the pool set; see [`pools`] | no cache |
//! | `cache_entries` | decimal `u64`, not 0: entries the file holds | `4096` |
//! | `cache_bytes` | decimal `u64`, not 0: bytes of account data the file holds | `16777216` |
//! | `cache_label` | the operator's cluster label, at most 64 bytes; a file with another label starts empty | empty |
//! | `cache_empty` | `0` or `1`: start with an empty file | `0` |
//! | `cache_fill_dir` | directory for `fill.request` and `fill.result` (part D archive fill) | no fill |
//! | `pool_dump` | path, for tests: the pool set as of the root is written there | off |
//!
//! A build with the cargo feature `test-args` (off by default, for the
//! tests of this repository only) has two more keys, `cache_assume_empty`
//! and `cache_kill_after`; see [`config::CacheSettings`]. The normal build
//! refuses them like any unknown key.
//!
//! The `cache_*` keys need `cache`, and `cache` cannot be used with
//! `changed_back`. The pool set is every account that one of `owners`
//! owns. The file is made with all of its pages (`cache_entries` * 128 +
//! `cache_bytes` + 4,096 bytes), so on tmpfs its size is memory.
//!
//! A key is exactly 64 hexadecimal digits (either case) of the 32 raw
//! bytes, without prefix or blanks; duplicates are dropped. An empty value
//! is an empty list. Decimals are ASCII digits only, without sign or blank.
//! For a repeated key the last line counts. Example:
//!
//! ```text
//! mev-runner ... --set owners=<64 hex digits>,<64 hex digits> \
//!                --set accounts=<64 hex digits> --set stats_secs=5 --set burn_us=20
//! ```
//!
//! # Lifecycle
//!
//! `mev_create` parses the configuration, starts the reporter thread and
//! sends the subscription and a `GetBanks`; a transiently refused call is
//! retried with a backoff from the feed callback, a closed one (-3) is not
//! retried by this instance. `mev_destroy` stops and joins the reporter (it
//! is woken at once; the join waits for one report at most), then writes
//! one summary line to stderr; nothing else runs on module threads. Once
//! the handle is closed the module makes no host call.
//!
//! The library exports the optional `mev_module_info` with this package's
//! name and version, which the runner logs and puts in its stats lines.
//!
//! The shipped library has no transaction source: [`echo`] only injects
//! through [`Placeholder::with_source`], which tests use with explicit
//! transaction bytes.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod config;
pub mod echo;
pub mod fault;
pub mod mirror;
pub mod pools;
pub mod stats;
#[cfg(test)]
mod tests;

use {
    crate::{
        config::{Settings, SettingsError, hex_key},
        echo::{Echo, TxSource},
        fault::{Faults, HangRelease},
        mirror::Mirror,
        stats::{LOG_ERROR, LOG_INFO, Reporter, Stats},
    },
    mev_api::{
        abi::{Config, Host, MevModule, Record},
        wire::{FeedItem, FeedRecord, KIND_CAUGHT_UP},
    },
    std::{sync::Arc, time::Duration},
};

pub type Pubkey = [u8; 32];

/// Why [`Placeholder::with_source`] failed.
#[derive(Debug)]
pub enum CreateError {
    Settings(SettingsError),
    /// The reporter thread, or the thread that opens the cache file,
    /// could not be started.
    Thread(std::io::Error),
}

impl core::fmt::Display for CreateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Settings(error) => write!(f, "configuration: {error}"),
            Self::Thread(error) => write!(f, "thread: {error}"),
        }
    }
}

/// The module. See the [crate docs](crate).
pub struct Placeholder {
    host: Host,
    settings: Settings,
    mirror: Mirror,
    echo: Echo,
    faults: Faults,
    stats: Arc<Stats>,
    /// Joined when the module is dropped.
    reporter: Option<Reporter>,
}

impl Placeholder {
    /// Builds the module with an optional transaction source for
    /// `echo_inject`. The exported `mev_create` passes `None`.
    pub fn with_source(
        host: Host,
        config: Config<'_>,
        source: Option<Box<dyn TxSource>>,
    ) -> Result<Self, CreateError> {
        let settings = Settings::parse(&config).map_err(CreateError::Settings)?;
        let stats = Arc::new(Stats::default());
        let reporter = if settings.stats_secs == 0 {
            None
        } else {
            let period = Duration::from_secs(settings.stats_secs);
            Some(
                Reporter::spawn(host.clone(), Arc::clone(&stats), period)
                    .map_err(CreateError::Thread)?,
            )
        };
        let mut module = Self {
            mirror: Mirror::new(&settings, host.shred_version()).map_err(CreateError::Thread)?,
            echo: Echo::new(settings.echo_inject, settings.echo_amount_base, source),
            faults: Faults::new(settings.burn_us, settings.hang_after),
            host,
            settings,
            stats,
            reporter,
        };
        module.host.log(LOG_INFO, &module.describe());
        #[cfg(feature = "test-args")]
        if module
            .settings
            .cache
            .as_ref()
            .is_some_and(|cache| cache.test_only_assume_empty)
        {
            // At every start with it, whether or not it has an effect.
            module.host.log(
                stats::LOG_WARN,
                "placeholder: WARNING: cache_assume_empty is set. This is a test build and a test \
                 argument: a cache file made by this start is taken as whole without a fill. \
                 Never use it on a real cluster",
            );
        }
        let now = module.host.now_ns();
        module.mirror.poll(&module.host, &module.stats, now);
        module.mirror.publish(&module.stats, now);
        Ok(module)
    }

    fn describe(&self) -> String {
        let settings = &self.settings;
        let first = |keys: &[Pubkey]| keys.first().map(hex_key).unwrap_or_default();
        format!(
            "placeholder: generation={} owners={} (first {}) accounts={} (first {}) \
             sub_flags={:#x} max_account_bytes={} stats_secs={} burn_us={} hang_after={:?} \
             echo_inject={} source={} shred_version={}",
            self.host.generation(),
            settings.owners.len(),
            first(&settings.owners),
            settings.accounts.len(),
            first(&settings.accounts),
            settings.sub_flags,
            settings.max_account_bytes,
            settings.stats_secs,
            settings.burn_us,
            settings.hang_after,
            settings.echo_inject,
            self.echo.has_source(),
            // 0: the validator of this session did not state it.
            self.host.shred_version().unwrap_or(0),
        )
    }

    /// Test hook: what the end of a callback does, without a record.
    #[cfg(test)]
    pub(crate) fn poll_for_tests(&mut self) {
        let now = self.host.now_ns();
        self.mirror.poll(&self.host, &self.stats, now);
        self.mirror.publish(&self.stats, now);
    }

    /// Test hook: [`Mirror::fill`].
    #[cfg(all(test, feature = "test-args"))]
    pub(crate) fn fill_for_tests(
        &mut self,
        slot: u64,
        entries: &[(Pubkey, Pubkey, u64, Vec<u8>)],
    ) -> mev_pool_cache::start::Fill {
        self.mirror.fill(&self.stats, slot, entries)
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn stats(&self) -> &Arc<Stats> {
        &self.stats
    }

    pub fn mirror(&self) -> &Mirror {
        &self.mirror
    }

    pub fn mirror_mut(&mut self) -> &mut Mirror {
        &mut self.mirror
    }

    pub fn echo(&self) -> &Echo {
        &self.echo
    }

    #[cfg(test)]
    pub(crate) fn echo_mut(&mut self) -> &mut Echo {
        &mut self.echo
    }

    /// Ends a `hang_after` hold.
    pub fn hang_release(&self) -> HangRelease {
        self.faults.release_handle()
    }

    /// `entry_ns`: the clock at callback entry, for latency; `now`: the
    /// clock after any fault delay, for everything else.
    fn handle(&mut self, record: &Record<'_>, entry_ns: u64, now: u64) {
        self.stats.count_kind(record.kind);
        // The compatible reading (design 28.2 item 5): a kind this module
        // does not know is already counted as `unknown` above; a known
        // body with ignored trailing bytes is counted and still processed.
        let parsed = match record.parse() {
            Ok(FeedItem::Known {
                record: parsed,
                ignored_trailing,
            }) => {
                if ignored_trailing {
                    self.stats.ignored_trailing.inc();
                }
                parsed
            }
            Ok(FeedItem::Unknown { .. }) => return,
            Err(_) => {
                self.stats.parse_errors.inc();
                return;
            }
        };
        // The time of a "caught up" record is that of the runner's sweep,
        // not of a publish.
        let publish_ns = if record.kind == KIND_CAUGHT_UP {
            0
        } else {
            parsed.prefix().publish_ns
        };
        if publish_ns != 0 {
            match entry_ns.checked_sub(publish_ns) {
                Some(latency) => self.stats.latency.record(latency),
                // Published "after" it was delivered: not a sample.
                None => self.stats.latency_future.inc(),
            }
        }
        self.mirror.on_record(&self.stats, record, &parsed, now);
        match &parsed {
            FeedRecord::TxCommit(view) => {
                self.echo
                    .on_tx_commit(&self.host, &self.stats, &self.mirror, view, now);
            }
            FeedRecord::InjectResult(result) => {
                self.echo.on_result(&self.host, &self.stats, result);
            }
            _ => {}
        }
    }
}

impl MevModule for Placeholder {
    fn create(host: Host, config: Config<'_>) -> Option<Self> {
        match Self::with_source(host.clone(), config, None) {
            Ok(module) => Some(module),
            Err(error) => {
                host.log(LOG_ERROR, &format!("placeholder: create failed: {error}"));
                None
            }
        }
    }

    fn on_record(&mut self, record: Record<'_>) {
        // Latency ends at callback entry: sampled before `burn_us` or
        // `hang_after` can add to it.
        let entry_ns = self.host.now_ns();
        let now = if self.faults.is_active() {
            self.faults.enter(&self.stats);
            self.host.now_ns()
        } else {
            entry_ns
        };
        self.handle(&record, entry_ns, now);
        self.mirror.poll(&self.host, &self.stats, now);
        self.mirror.publish(&self.stats, now);
    }
}

impl Drop for Placeholder {
    fn drop(&mut self) {
        // Wakes and joins the reporter (bounded by one report). The host
        // is closed by now when the glue drops the module, so the summary
        // goes to stderr.
        drop(self.reporter.take());
        eprintln!("{}", self.stats.summary());
    }
}

mev_api::declare_mev_module!(Placeholder);
mev_api::declare_mev_module_info!(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
