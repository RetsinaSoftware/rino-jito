//! `--mev-*` flags of `agave-validator run` (design 8). Every flag but
//! `--mev-socket` requires it; absent values take the `mev-api` defaults
//! through `MevConfig::new`, and the whole set is checked by
//! `MevConfig::validate` (layout, budget caps, BAM exclusion).
//! `--mev-inject` requires it by [`check_startup`], not by clap, so that
//! `--mev-inject` with `--bam-url` reports the conflict of design 30 first.
//! `--mev-max-injects-per-slot` sets the per-slot inject budget (design 6.2).
//! `--mev-status-cpu` and `--mev-status-spin` (design 21.6) place the
//! `mevStatus` thread; the CPU is checked against that thread's inherited
//! affinity when it starts. `--mev-disable-feed-numa-policy` turns off the
//! feed memory policy of design 29.1, which is on by default.

use {
    clap::{Arg, ArgMatches},
    solana_clap_utils::input_validators::is_parsable,
    solana_core::mev::{MevConfig, MevError, MevGateConfig},
    std::{path::PathBuf, str::FromStr},
};

pub fn args() -> Vec<Arg<'static, 'static>> {
    let value = |name: &'static str, long: &'static str, value_name: &'static str| {
        Arg::with_name(name)
            .long(long)
            .value_name(value_name)
            .takes_value(true)
            .requires("mev_socket")
    };
    vec![
        Arg::with_name("mev_socket")
            .long("mev-socket")
            .value_name("PATH")
            .takes_value(true)
            .help(
                "Enable the out-of-process MEV feed: listen for one runner on this Unix socket \
                 path once startup replay has finished. MEV and BAM exclude each other: startup \
                 fails if --bam-url is also set (a BAM node or a BAM registry URL), and while MEV \
                 runs, setBamUrl with a URL is refused and no runner attaches while a BAM URL is \
                 set; clearing the BAM URL is always allowed",
            ),
        value("mev_runner_uid", "mev-runner-uid", "UID")
            .validator(is_parsable::<u32>)
            .help("Only accept a runner with this uid [default: the validator's uid]"),
        Arg::with_name("mev_inject")
            .long("mev-inject")
            .takes_value(false)
            .help(
                "Enable transaction injection from the runner [default: off]; requires \
                 --mev-socket and, like it, excludes --bam-url",
            ),
        value("mev_feed_rings", "mev-feed-rings", "COUNT")
            .validator(is_parsable::<u32>)
            .help(
                "Feed rings in total, 4 fixed plus the per-thread pool, 4 to 1024, used as given \
                 [default: derived from the block production and replay thread counts, 64 to \
                 1024, and lowered if needed so that the feed region fits the 16 GiB a runner \
                 accepts by default; startup fails if 64 rings do not fit]",
            ),
        value("mev_feed_ring_bytes", "mev-feed-ring-bytes", "BYTES")
            .validator(is_parsable::<u64>)
            .help("Capacity of each feed ring, a power of two [default: 16 MiB]"),
        value("mev_max_account_bytes", "mev-max-account-bytes", "BYTES")
            .validator(is_parsable::<u32>)
            .help(
                "Most data bytes copied per account; 0 copies no account data [default: 65536, at \
                 most 1 MiB]",
            ),
        value("mev_max_record_bytes", "mev-max-record-bytes", "BYTES")
            .validator(is_parsable::<u32>)
            .help(
                "Largest feed record, header included; at least 160, the size of one transaction \
                 summary [default: 262144, at most 4 MiB]",
            ),
        value(
            "mev_max_commit_call_bytes",
            "mev-max-commit-call-bytes",
            "BYTES",
        )
        .validator(is_parsable::<u32>)
        .help(
            "Transaction record bytes per commit call, headers included. Account data, then \
             message bodies, then account entries are left out to stay within it, but every \
             matching transaction still gets a 160-byte summary, even at 0 [default: 1 MiB, at \
             most 4 MiB]",
        ),
        value(
            "mev_max_injects_per_slot",
            "mev-max-injects-per-slot",
            "COUNT",
        )
        .validator(is_parsable::<u32>)
        .help("Injected requests executed per slot [default: 64]"),
        value("mev_status_cpu", "mev-status-cpu", "CPU")
            .validator(is_parsable::<usize>)
            .help(
                "Pin the MEV status thread to this CPU, which must be in the validator's CPU \
                 affinity, or startup fails [default: unpinned]",
            ),
        Arg::with_name("mev_status_spin")
            .long("mev-status-spin")
            .takes_value(false)
            .requires("mev_socket")
            .help(
                "While a runner is attached, the MEV status thread spins to each 100 µs deadline \
                 instead of sleeping, using a whole CPU; best with --mev-status-cpu [default: \
                 sleep]",
            ),
        value(
            "mev_max_unreleased_sessions",
            "mev-max-unreleased-sessions",
            "COUNT",
        )
        .validator(is_parsable::<u32>)
        .help(
            "Stop admitting runners after this many sessions report a memory release failure. \
             Already admitted sessions can fail when they end, so the reported total can exceed \
             this threshold. Minimum 1 [default: 2]",
        ),
        Arg::with_name("mev_disable_feed_numa_policy")
            .long("mev-disable-feed-numa-policy")
            .takes_value(false)
            .requires("mev_socket")
            .help(
                "Do not bind the feed's shared memory to the NUMA nodes the validator may use; it \
                 is then mapped as upstream, with no get_mempolicy, mbind or mprotect call, and \
                 follows the validator's inherited memory placement. By default, and only while \
                 the validator runs under the default memory policy, it is bound when created, \
                 before its pages are first touched, which keeps automatic NUMA balancing from \
                 scanning and moving it; pages are still placed by first touch. A validator \
                 started under a memory policy of its own (e.g. numactl --membind) keeps it, \
                 nothing is bound, and mevStatus reports feedNumaPolicy \"inherited\". A refused \
                 binding is logged once and ignored; mevStatus reports the outcome as \
                 feedNumaPolicy [default: the feed memory policy is on]",
            ),
        Arg::with_name("mev_track_leader_tx_index")
            .long("mev-track-leader-tx-index")
            .takes_value(false)
            .requires("mev_socket")
            .help(
                "Track transaction indexes in the PoH recorder also without transaction status \
                 recording, so feed records of transactions this validator commits as leader \
                 carry their position in the block. Adds one lock shared by all block production \
                 threads to every recorded batch [default: off; without transaction status \
                 recording those records carry no index]",
            ),
        Arg::with_name("mev_gate_wait_us")
            .long("mev-gate-wait-us")
            .value_name("US")
            .takes_value(true)
            .validator(is_parsable::<u64>)
            .help(
                "Bounded post-commit market-gate hard wait in microseconds (0 disables wait; \
                 clamped to <= 10000). Requires --mev-inject and excludes --bam-url [default: 0]",
            ),
        Arg::with_name("mev_gate_decision_wait_us")
            .long("mev-gate-decision-wait-us")
            .value_name("US")
            .takes_value(true)
            .validator(is_parsable::<u64>)
            .help(
                "Initial wait in microseconds before requiring PendingBuild or an arriving \
                 InjectRequest (0 uses --mev-gate-wait-us; clamped to <= --mev-gate-wait-us). \
                 Requires --mev-inject and excludes --bam-url [default: 0]",
            ),
        Arg::with_name("mev_gate_batch_split")
            .long("mev-gate-batch-split")
            .takes_value(false)
            .help(
                "Defer later transactions in the same banking batch sharing writable gated \
                 accounts with an admitted trigger transaction. Requires --mev-inject and \
                 excludes --bam-url [default: off]",
            ),
        Arg::with_name("mev_gate_slot_budget_us")
            .long("mev-gate-slot-budget-us")
            .value_name("US")
            .takes_value(true)
            .validator(is_parsable::<u64>)
            .help(
                "Cumulative maximum market-gate wait per slot in microseconds (clamped to <= \
                 50000). Requires --mev-inject and excludes --bam-url [default: 25000]",
            ),
        Arg::with_name("mev_gate_min_slot_remaining_ms")
            .long("mev-gate-min-slot-remaining-ms")
            .value_name("MS")
            .takes_value(true)
            .validator(is_parsable::<u64>)
            .help(
                "Minimum remaining slot time in milliseconds below which the market gate bypasses \
                 immediately (clamped to >= 20). Requires --mev-inject and excludes --bam-url \
                 [default: 50]",
            ),
        Arg::with_name("mev_gate_dry_run")
            .long("mev-gate-dry-run")
            .takes_value(false)
            .help(
                "Observe market-gate triggers and split/deferral counters without deferring \
                 transactions or waiting. Requires --mev-inject and excludes --bam-url [default: \
                 off]",
            ),
    ]
}

fn any_gate_flag_present(matches: &ArgMatches) -> bool {
    matches.is_present("mev_gate_wait_us")
        || matches.is_present("mev_gate_decision_wait_us")
        || matches.is_present("mev_gate_batch_split")
        || matches.is_present("mev_gate_slot_budget_us")
        || matches.is_present("mev_gate_min_slot_remaining_ms")
        || matches.is_present("mev_gate_dry_run")
}

fn check_startup_flags(
    socket: bool,
    inject: bool,
    gate_flag: bool,
    bam_configured: bool,
) -> Result<(), MevError> {
    if (socket || inject || gate_flag) && bam_configured {
        return Err(MevError::WithBam {
            inject: inject || gate_flag,
        });
    }
    if gate_flag && !inject {
        return Err(MevError::GateWithoutInject);
    }
    solana_core::mev::check_startup(socket, inject, bam_configured)
}

fn parsed<T: FromStr>(matches: &ArgMatches, name: &str, default: T) -> Result<T, String> {
    match matches.value_of(name) {
        Some(value) => value
            .parse()
            .map_err(|_| format!("invalid value for --{}", name.replace('_', "-"))),
        None => Ok(default),
    }
}

/// Design 30, run before any other startup work: `--mev-socket` or
/// `--mev-inject` together with an effective `--bam-url` (a node's or a
/// registry's; an empty one disables BAM) is refused with one error naming
/// both options, `--mev-inject` when given; then `--mev-inject` without
/// `--mev-socket` is refused. An invalid `--bam-url` reports its own error.
/// Without either MEV flag nothing is read, so a validator without MEV
/// starts, and fails, exactly as before.
pub fn check_startup(matches: &ArgMatches) -> Result<(), Box<dyn std::error::Error>> {
    let socket = matches.is_present("mev_socket");
    let inject = matches.is_present("mev_inject");
    let gate = any_gate_flag_present(matches);
    if !socket && !inject && !gate {
        return Ok(());
    }
    let bam_configured = crate::commands::bam::bam_url(matches)?.is_some();
    check_startup_flags(socket, inject, gate, bam_configured)?;
    Ok(())
}

/// The MEV configuration, or `None` without `--mev-socket`. `bam_configured`:
/// a BAM URL is set at startup.
pub fn new_config(matches: &ArgMatches, bam_configured: bool) -> Result<Option<MevConfig>, String> {
    check_startup_flags(
        matches.is_present("mev_socket"),
        matches.is_present("mev_inject"),
        any_gate_flag_present(matches),
        bam_configured,
    )
    .map_err(|error| error.to_string())?;
    let Some(socket) = matches.value_of("mev_socket") else {
        return Ok(None);
    };
    let defaults = MevConfig::new(PathBuf::from(socket));
    let raw_gate = MevGateConfig {
        wait_us: parsed(matches, "mev_gate_wait_us", defaults.gate.wait_us)?,
        decision_wait_us: parsed(
            matches,
            "mev_gate_decision_wait_us",
            defaults.gate.decision_wait_us,
        )?,
        batch_split: matches.is_present("mev_gate_batch_split"),
        slot_budget_us: parsed(
            matches,
            "mev_gate_slot_budget_us",
            defaults.gate.slot_budget_us,
        )?,
        min_slot_remaining_ms: parsed(
            matches,
            "mev_gate_min_slot_remaining_ms",
            defaults.gate.min_slot_remaining_ms,
        )?,
        dry_run: matches.is_present("mev_gate_dry_run"),
    };
    let gate = raw_gate.clamped();
    if raw_gate.was_clamped() {
        log::warn!(
            "MEV gate CLI options clamped to safe bounds: wait_us={} decision_wait_us={} \
             slot_budget_us={} min_slot_remaining_ms={}",
            gate.wait_us,
            gate.decision_wait_us,
            gate.slot_budget_us,
            gate.min_slot_remaining_ms,
        );
    }
    let config = MevConfig {
        runner_uid: matches
            .value_of("mev_runner_uid")
            .map(|uid| {
                uid.parse()
                    .map_err(|_| "invalid value for --mev-runner-uid".to_string())
            })
            .transpose()?,
        inject: matches.is_present("mev_inject"),
        // Given: that total, whatever its value. Absent: derived at startup.
        feed_rings: matches
            .value_of("mev_feed_rings")
            .map(|rings| {
                rings
                    .parse()
                    .map_err(|_| "invalid value for --mev-feed-rings".to_string())
            })
            .transpose()?,
        feed_ring_bytes: parsed(matches, "mev_feed_ring_bytes", defaults.feed_ring_bytes)?,
        max_account_bytes: parsed(matches, "mev_max_account_bytes", defaults.max_account_bytes)?,
        max_record_bytes: parsed(matches, "mev_max_record_bytes", defaults.max_record_bytes)?,
        max_commit_call_bytes: parsed(
            matches,
            "mev_max_commit_call_bytes",
            defaults.max_commit_call_bytes,
        )?,
        max_injects_per_slot: parsed(
            matches,
            "mev_max_injects_per_slot",
            defaults.max_injects_per_slot,
        )?,
        status_cpu: matches
            .value_of("mev_status_cpu")
            .map(|cpu| {
                cpu.parse()
                    .map_err(|_| "invalid value for --mev-status-cpu".to_string())
            })
            .transpose()?,
        status_spin: matches.is_present("mev_status_spin"),
        max_unreleased_sessions: parsed(
            matches,
            "mev_max_unreleased_sessions",
            defaults.max_unreleased_sessions,
        )?,
        track_leader_tx_index: matches.is_present("mev_track_leader_tx_index"),
        feed_numa_policy: !matches.is_present("mev_disable_feed_numa_policy"),
        gate,
        ..defaults
    };
    config
        .validate(bam_configured)
        .map_err(|error| error.to_string())?;
    Ok(Some(config))
}

#[cfg(test)]
mod tests {
    use {super::*, clap::App};

    fn extract(args: &[&str], bam: bool) -> Result<Option<MevConfig>, String> {
        let matches = App::new("test")
            .args(&super::args())
            .get_matches_from_safe(std::iter::once("test").chain(args.iter().copied()))
            .map_err(|error| error.to_string())?;
        new_config(&matches, bam)
    }

    /// The help of `--mev-max-unreleased-sessions`, as rendered, says what
    /// the count limits and that a session admitted before it was reached
    /// can still fail to be released after it.
    #[test]
    fn the_unreleased_sessions_help_explains_already_admitted_sessions()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut rendered = Vec::new();
        App::new("test")
            .args(&super::args())
            .write_long_help(&mut rendered)?;
        let rendered = String::from_utf8(rendered)?;
        // Whatever width the help was wrapped to.
        let help = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        let (_, entry) = help
            .split_once("--mev-max-unreleased-sessions <COUNT>")
            .ok_or("the flag is listed with its value name")?;
        let (entry, _) = entry
            .split_once("[default: 2]")
            .ok_or("the flag's help ends with its default")?;
        for phrase in [
            "Stop admitting runners after this many sessions",
            "memory release failure",
            "Already admitted sessions can fail when they end",
            "total can exceed this threshold",
            "Minimum 1",
        ] {
            assert!(entry.contains(phrase), "{phrase:?} is not in {entry:?}");
        }
        Ok(())
    }

    #[test]
    fn off_without_the_socket() {
        assert_eq!(extract(&[], false), Ok(None));
    }

    #[test]
    fn other_flags_require_the_socket() {
        assert!(extract(&["--mev-feed-rings", "8"], false).is_err());
        assert!(extract(&["--mev-inject"], false).is_err());
        assert!(extract(&["--mev-runner-uid", "1000"], false).is_err());
        assert!(extract(&["--mev-status-cpu", "24"], false).is_err());
        assert!(extract(&["--mev-status-spin"], false).is_err());
        assert!(extract(&["--mev-track-leader-tx-index"], false).is_err());
        assert!(extract(&["--mev-disable-feed-numa-policy"], false).is_err());
    }

    /// Design 29.1: the feed memory policy is on by default and
    /// `--mev-disable-feed-numa-policy` turns it off; the flag takes no
    /// value.
    #[test]
    fn feed_numa_policy_is_on_unless_disabled() {
        let config = extract(&["--mev-socket", "/run/mev.sock"], false)
            .unwrap()
            .unwrap();
        assert!(config.feed_numa_policy);
        let config = extract(
            &[
                "--mev-socket",
                "/run/mev.sock",
                "--mev-disable-feed-numa-policy",
            ],
            false,
        )
        .unwrap()
        .unwrap();
        assert!(!config.feed_numa_policy);
        assert_eq!(
            config,
            MevConfig {
                feed_numa_policy: false,
                ..MevConfig::new(PathBuf::from("/run/mev.sock"))
            }
        );
        let args = [
            "--mev-socket",
            "/run/mev.sock",
            "--mev-disable-feed-numa-policy",
            "yes",
        ];
        assert!(extract(&args, false).is_err());
    }

    /// Design 24.3: leader transaction index tracking is off unless asked
    /// for; the flag sets the field `Validator::new` decides the recorder by.
    #[test]
    fn leader_tx_index_tracking_is_opt_in() {
        let config = extract(&["--mev-socket", "/run/mev.sock"], false)
            .unwrap()
            .unwrap();
        assert!(!config.track_leader_tx_index);
        let config = extract(
            &[
                "--mev-socket",
                "/run/mev.sock",
                "--mev-track-leader-tx-index",
            ],
            false,
        )
        .unwrap()
        .unwrap();
        assert!(config.track_leader_tx_index);
    }

    /// Design 21.6: unpinned and sleeping by default; the CPU is any
    /// `usize` here (the status thread checks it against its inherited
    /// affinity at startup) and the spin is a switch.
    #[test]
    fn status_cpu_and_spin() {
        let config = extract(&["--mev-socket", "/run/mev.sock"], false)
            .unwrap()
            .unwrap();
        assert_eq!((config.status_cpu, config.status_spin), (None, false));
        let config = extract(
            &[
                "--mev-socket",
                "/run/mev.sock",
                "--mev-status-cpu",
                "24",
                "--mev-status-spin",
            ],
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!((config.status_cpu, config.status_spin), (Some(24), true));
        let config = extract(
            &["--mev-socket", "/run/mev.sock", "--mev-status-spin"],
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!((config.status_cpu, config.status_spin), (None, true));
        for invalid in ["-1", "cpu", ""] {
            let args = ["--mev-socket", "/run/mev.sock", "--mev-status-cpu", invalid];
            assert!(extract(&args, false).is_err(), "{invalid:?}");
        }
    }

    /// Design 23.2: the limit of sessions whose memory could not be
    /// released is 2 by default and any positive `u32`; 0 is refused.
    #[test]
    fn max_unreleased_sessions() {
        let with = |value: &'static str| {
            extract(
                &[
                    "--mev-socket",
                    "/run/mev.sock",
                    "--mev-max-unreleased-sessions",
                    value,
                ],
                false,
            )
        };
        let config = extract(&["--mev-socket", "/run/mev.sock"], false)
            .unwrap()
            .unwrap();
        assert_eq!(config.max_unreleased_sessions, 2);
        assert_eq!(with("1").unwrap().unwrap().max_unreleased_sessions, 1);
        assert_eq!(
            with("4294967295").unwrap().unwrap().max_unreleased_sessions,
            u32::MAX
        );
        let error = with("0").unwrap_err();
        assert!(error.contains("at least 1"), "{error}");
        for invalid in ["-1", "4294967296", "many", ""] {
            assert!(with(invalid).is_err(), "{invalid:?}");
        }
        assert!(extract(&["--mev-max-unreleased-sessions", "2"], false).is_err());
    }

    #[test]
    fn defaults() {
        assert_eq!(
            extract(&["--mev-socket", "/run/mev.sock"], false),
            Ok(Some(MevConfig::new(PathBuf::from("/run/mev.sock"))))
        );
    }

    #[test]
    fn values_and_caps() {
        let config = extract(
            &[
                "--mev-socket",
                "/run/mev.sock",
                "--mev-runner-uid",
                "1000",
                "--mev-feed-rings",
                "8",
                "--mev-feed-ring-bytes",
                "1048576",
                "--mev-max-account-bytes",
                "1048576",
                "--mev-max-record-bytes",
                "4096",
                "--mev-max-commit-call-bytes",
                "4194304",
                "--mev-max-injects-per-slot",
                "16",
            ],
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(config.runner_uid, Some(1000));
        assert_eq!(
            (config.feed_rings, config.feed_ring_bytes),
            (Some(8), 1 << 20)
        );
        assert_eq!(
            (
                config.max_account_bytes,
                config.max_record_bytes,
                config.max_commit_call_bytes,
                config.max_injects_per_slot
            ),
            (1 << 20, 4096, 4 << 20, 16)
        );
        for (raw, expected) in [("2097152", 2 << 20), ("4194304", 4 << 20)] {
            let args = [
                "--mev-socket",
                "/run/mev.sock",
                "--mev-max-record-bytes",
                raw,
            ];
            let config = extract(&args, false).unwrap().unwrap();
            assert_eq!(config.max_record_bytes, expected);
        }
        for invalid in [
            ["--mev-max-account-bytes", "1048577"],
            ["--mev-max-record-bytes", "4194305"],
            ["--mev-max-commit-call-bytes", "4194305"],
            ["--mev-feed-rings", "3"],
            ["--mev-feed-ring-bytes", "3000000"],
            ["--mev-feed-rings", "many"],
            ["--mev-runner-uid", "-1"],
            ["--mev-max-injects-per-slot", "4294967296"],
            ["--mev-max-injects-per-slot", "-1"],
        ] {
            let args = ["--mev-socket", "/run/mev.sock", invalid[0], invalid[1]];
            assert!(extract(&args, false).is_err(), "{invalid:?}");
        }
    }

    /// Design 21.3: `--mev-max-record-bytes` below 160 is refused at startup;
    /// 160 is admitted with the smallest feed ring and with four feed rings,
    /// and `--mev-max-commit-call-bytes 0` and `--mev-max-account-bytes 0`
    /// are valid.
    #[test]
    fn record_floor_and_zero_budgets() {
        let with = |extra: &[&str]| {
            let mut args = vec!["--mev-socket", "/run/mev.sock"];
            args.extend_from_slice(extra);
            extract(&args, false)
        };
        let error = with(&["--mev-max-record-bytes", "159"]).unwrap_err();
        assert!(error.contains("160"), "{error}");
        let config = with(&[
            "--mev-max-record-bytes",
            "160",
            "--mev-feed-rings",
            "4",
            "--mev-feed-ring-bytes",
            "4096",
            "--mev-max-commit-call-bytes",
            "0",
            "--mev-max-account-bytes",
            "0",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            (
                config.max_record_bytes,
                config.feed_rings,
                config.max_commit_call_bytes,
                config.max_account_bytes
            ),
            (160, Some(4), 0, 0)
        );
    }

    /// Design 24.2: without `--mev-feed-rings` the count is left to be
    /// derived at startup; with it, the given total is kept as explicit,
    /// also when it is 64 (the smallest derived total), from 4 to 1024.
    #[test]
    fn feed_rings_are_derived_unless_given() {
        let with = |rings: &str| {
            extract(
                &["--mev-socket", "/run/mev.sock", "--mev-feed-rings", rings],
                false,
            )
        };
        let derived = extract(&["--mev-socket", "/run/mev.sock"], false)
            .unwrap()
            .unwrap();
        assert_eq!(derived.feed_rings, None);
        let explicit = with("64").unwrap().unwrap();
        assert_eq!(explicit.feed_rings, Some(64));
        assert_ne!(explicit, derived);
        // An explicit count is the layout's count; a derived one is planned
        // from the thread configuration, here a 96-CPU one.
        let threads = solana_core::mev::PublisherThreads {
            block_production_workers: 4,
            scheduler_bindings: false,
            scheduler_handler_threads: 24,
        };
        let derived_plan = derived.feed_ring_plan(&threads);
        assert_eq!(
            (
                derived_plan.total,
                derived_plan.explicit,
                derived_plan.undersized()
            ),
            (100, false, false)
        );
        let explicit_plan = explicit.feed_ring_plan(&threads);
        assert_eq!(
            (
                explicit_plan.total,
                explicit_plan.explicit,
                explicit_plan.undersized()
            ),
            (64, true, true)
        );
        for (rings, total) in [("4", 4), ("1024", 1024)] {
            assert_eq!(with(rings).unwrap().unwrap().feed_rings, Some(total));
        }
        for refused in ["0", "3", "1025", "4294967296"] {
            assert!(with(refused).is_err(), "{refused}");
        }
        let error = with("1025").unwrap_err();
        assert!(error.contains("1024"), "{error}");
    }

    /// The dormant inject count takes any `u32`, its maximum included.
    #[test]
    fn injects_per_slot_takes_any_u32() {
        let args = [
            "--mev-socket",
            "/run/mev.sock",
            "--mev-max-injects-per-slot",
            "4294967295",
        ];
        let config = extract(&args, false).unwrap().unwrap();
        assert_eq!(config.max_injects_per_slot, u32::MAX);
        let args = [
            "--mev-socket",
            "/run/mev.sock",
            "--mev-max-injects-per-slot",
            "0",
        ];
        assert_eq!(
            extract(&args, false).unwrap().unwrap().max_injects_per_slot,
            0
        );
    }

    #[test]
    fn inject_requires_socket_and_excludes_bam() {
        let inject = ["--mev-socket", "/run/mev.sock", "--mev-inject"];
        let config = extract(&inject, false).unwrap().unwrap();
        assert!(config.inject);
        let error = extract(&inject, true).unwrap_err();
        assert!(
            error.contains("--mev-inject") && error.contains("--bam-url"),
            "{error}"
        );
    }

    /// Design 30 with the parser of `agave-validator run` itself and the
    /// check `execute` runs first.
    mod startup {
        use {
            super::super::{check_startup, new_config},
            crate::{
                cli::{DefaultArgs, thread_args::thread_args},
                commands::{bam::bam_url, run::args::add_args},
            },
            clap::App,
        };

        const SOCKET: [&str; 2] = ["--mev-socket", "/run/mev.sock"];
        /// A node, a bare host given one, and a registry (discovery).
        const BAM_URLS: [&str; 3] = [
            "http://bam.example:50055",
            "bam.example",
            "https://registry.example/v1/nodes",
        ];

        /// The early check, and `new_config` on the same matches when that
        /// passes: `Err` with the error text of whichever refused.
        fn run(args: &[&str]) -> Result<bool, String> {
            let default_args = DefaultArgs::default();
            let matches = add_args(App::new("run"), &default_args)
                .args(&thread_args(&default_args.thread_args))
                .get_matches_from_safe(std::iter::once("run").chain(args.iter().copied()))
                .map_err(|error| error.to_string())?;
            check_startup(&matches).map_err(|error| error.to_string())?;
            let bam = bam_url(&matches)
                .map_err(|error| error.to_string())?
                .is_some();
            Ok(new_config(&matches, bam)?.is_some())
        }

        fn assert_conflict(args: &[&str], flag: &str) {
            let error = run(args).unwrap_err();
            for part in [flag, "--bam-url", "choose one"] {
                assert!(
                    error.contains(part),
                    "{args:?}: {part:?} is not in {error:?}"
                );
            }
        }

        #[test]
        fn mev_with_any_bam_url_is_refused() {
            for url in BAM_URLS {
                assert_conflict(&[SOCKET[0], SOCKET[1], "--bam-url", url], "--mev-socket");
                assert_conflict(
                    &[SOCKET[0], SOCKET[1], "--bam-url", url, "--bam-direct"],
                    "--mev-socket",
                );
                assert_conflict(&["--bam-url", url, SOCKET[0], SOCKET[1]], "--mev-socket");
                assert_conflict(
                    &[SOCKET[0], SOCKET[1], "--mev-inject", "--bam-url", url],
                    "--mev-inject",
                );
                assert_conflict(
                    &[
                        SOCKET[0],
                        SOCKET[1],
                        "--mev-inject",
                        "--bam-url",
                        url,
                        "--bam-direct",
                    ],
                    "--mev-inject",
                );
                // The conflict comes before the missing socket.
                assert_conflict(&["--mev-inject", "--bam-url", url], "--mev-inject");
            }
        }

        #[test]
        fn an_empty_bam_url_disables_bam() {
            let bams: [&[&'static str]; 4] = [
                &["--bam-url"],
                &["--bam-url", ""],
                &["--bam-url", "   "],
                &[],
            ];
            let with = |head: &[&'static str], bam: &[&'static str]| {
                let mut args = head.to_vec();
                args.extend_from_slice(bam);
                args
            };
            for bam in bams {
                let args = with(&SOCKET, bam);
                assert_eq!(run(&args), Ok(true), "{args:?}");
                let args = with(&[SOCKET[0], SOCKET[1], "--mev-inject"], bam);
                assert_eq!(run(&args), Ok(true), "{args:?}");
                let args = with(&["--mev-inject"], bam);
                assert_eq!(
                    run(&args),
                    Err("--mev-inject requires --mev-socket".to_string()),
                    "{args:?}"
                );
            }
        }

        #[test]
        fn without_mev_bam_is_untouched() {
            for url in BAM_URLS {
                assert_eq!(run(&["--bam-url", url]), Ok(false));
            }
            assert_eq!(run(&[]), Ok(false));
            // Not read by the early check; `execute` reports it later, as
            // before.
            let default_args = DefaultArgs::default();
            let matches = add_args(App::new("run"), &default_args)
                .args(&thread_args(&default_args.thread_args))
                .get_matches_from_safe(["run", "--bam-url", "ftp://bam.example"])
                .unwrap();
            assert!(check_startup(&matches).is_ok());
        }

        #[test]
        fn an_invalid_bam_url_with_mev_reports_itself() {
            let error = run(&[SOCKET[0], SOCKET[1], "--bam-url", "ftp://bam.example"]).unwrap_err();
            assert!(error.contains("unsupported scheme"), "{error}");
        }

        /// Only `--mev-inject` lost its clap requirement: another MEV flag
        /// without the socket is still refused by the parser, also with a
        /// BAM URL, and an invalid value of its own is reported as before.
        #[test]
        fn other_flags_keep_their_requirement() {
            for url in [None, Some(BAM_URLS[0])] {
                let mut args = vec!["--mev-feed-rings", "8"];
                args.extend(url.map(|url| ["--bam-url", url]).into_iter().flatten());
                let error = run(&args).unwrap_err();
                assert!(error.contains("--mev-socket"), "{args:?}: {error}");
            }
            let error = run(&[SOCKET[0], SOCKET[1], "--mev-feed-rings", "many"]).unwrap_err();
            assert!(error.contains("mev-feed-rings"), "{error}");
        }

        #[test]
        fn gate_flags_require_inject_exclude_bam_and_clamp() {
            // Every --mev-gate-* flag without --mev-inject fails cleanly.
            for gate_args in [
                &["--mev-gate-wait-us", "1500"][..],
                &["--mev-gate-decision-wait-us", "500"][..],
                &["--mev-gate-batch-split"][..],
                &["--mev-gate-slot-budget-us", "10000"][..],
                &["--mev-gate-min-slot-remaining-ms", "40"][..],
                &["--mev-gate-dry-run"][..],
            ] {
                let mut with_sock = SOCKET.to_vec();
                with_sock.extend_from_slice(gate_args);
                let err = run(&with_sock).unwrap_err();
                assert!(err.contains("--mev-inject"), "{gate_args:?}: {err}");

                // With --bam-url, BAM mutual exclusion is reported first.
                let mut with_bam = gate_args.to_vec();
                with_bam.extend_from_slice(&["--bam-url", BAM_URLS[0]]);
                let err = run(&with_bam).unwrap_err();
                assert!(err.contains("--bam-url"), "{gate_args:?}: {err}");
            }

            // Defaults are all OFF when --mev-inject is set without gate flags.
            let cfg = super::extract(&["--mev-socket", "/run/mev.sock", "--mev-inject"], false)
                .unwrap()
                .unwrap();
            assert_eq!(cfg.gate, super::MevGateConfig::default());
            assert!(!cfg.gate.is_armed());

            // Values above/below hard limits are clamped identically to setMevGate.
            let cfg = super::extract(
                &[
                    "--mev-socket",
                    "/run/mev.sock",
                    "--mev-inject",
                    "--mev-gate-wait-us",
                    "99999",
                    "--mev-gate-decision-wait-us",
                    "50000",
                    "--mev-gate-batch-split",
                    "--mev-gate-slot-budget-us",
                    "999999",
                    "--mev-gate-min-slot-remaining-ms",
                    "5",
                    "--mev-gate-dry-run",
                ],
                false,
            )
            .unwrap()
            .unwrap();
            assert_eq!(cfg.gate.wait_us, solana_core::mev::MAX_MEV_GATE_WAIT_US);
            assert_eq!(
                cfg.gate.decision_wait_us,
                solana_core::mev::MAX_MEV_GATE_WAIT_US
            );
            assert!(cfg.gate.batch_split);
            assert_eq!(
                cfg.gate.slot_budget_us,
                solana_core::mev::MAX_MEV_GATE_SLOT_BUDGET_US
            );
            assert_eq!(
                cfg.gate.min_slot_remaining_ms,
                solana_core::mev::MIN_MEV_GATE_MIN_SLOT_REMAINING_MS
            );
            assert!(cfg.gate.dry_run);
        }
    }
}
