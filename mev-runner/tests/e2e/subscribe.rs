//! Design 34.2 end to end: a module that subscribes as fast as it can, the
//! real runner, and the real host (`mev-host`) with its default timing.

use {
    super::{
        EXIT_CLEAN, Runner, RunnerArgs, TempDir, field,
        harness::{SOCKET_NAME, layout_config, limits},
        wait_until,
    },
    mev_host::{Host, HostConfig},
    std::{
        thread,
        time::{Duration, Instant},
    },
};

/// Index of a Goodbye in the host's `detaches`.
const GOODBYE: usize = 7;

/// The module floods for `flood_ms`; its newest accepted version must become
/// active although nothing is submitted afterwards, and SIGTERM must end the
/// session as a Goodbye at the host and exit 0.
fn flood(flood_ms: u64, threads: usize, accounts: usize) {
    let dir = TempDir::new("flood");
    let mut config = HostConfig::new(dir.path().join(SOCKET_NAME));
    config.layout = layout_config();
    config.limits = limits();
    let socket = config.socket_path.clone();
    let host = std::sync::Arc::new(Host::new(config).unwrap());
    host.start_service().unwrap();
    host.start_accepting().unwrap();
    let args = RunnerArgs::probe(
        "spin",
        &[
            format!("flood_ms={flood_ms}"),
            format!("flood_threads={threads}"),
            format!("flood_accounts={accounts}"),
        ],
    );
    let mut runner = Runner::spawn(&socket, &args);
    let report = runner.wait_for_line("the end of the flood", |line| {
        line.contains("probe: flood accepted=")
    });
    let ended = Instant::now();
    let accepted = field(&report, "accepted=");
    let refused = field(&report, "refused=");
    let last: Vec<u64> = report
        .split_once("last=")
        .unwrap()
        .1
        .split(',')
        .map(|version| version.parse().unwrap())
        .collect();
    assert_eq!(last.len(), threads);

    // Every version the module saw active, in order. Two intervals and the
    // rounds of both sides are enough for the newest; this waits longer.
    let active = |runner: &Runner| -> Vec<u64> {
        runner
            .lines()
            .iter()
            .filter(|line| line.contains("probe: active version="))
            .map(|line| field(line, "version="))
            .collect()
    };
    let is_newest = |active: &[u64]| active.last().is_some_and(|version| last.contains(version));
    while !is_newest(&active(&runner)) && ended.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(1));
    }
    let newest_after = ended.elapsed();
    // Long enough for one more: none may come after the newest.
    thread::sleep(Duration::from_millis(250));
    let active = active(&runner);
    let in_force = host.status().sub_version;

    runner.signal(libc::SIGTERM);
    let exit = runner.wait_exit();
    wait_until(None, "the host to see the end", || !host.status().attached);
    let totals = host.status().totals;
    host.shutdown();
    let stats = runner.line_starting("mev-runner stats:");
    let [queued, sent, replaced] = ["queued:", "sent:", "replaced:"]
        .map(|key| stats.contains(key).then(|| field(&stats, key)));
    eprintln!(
        "flood {flood_ms} ms, {threads} threads, {accounts} accounts: accepted={accepted} \
         refused={refused} last={last:?} active={active:?} in_force={in_force:?} \
         newest_after={newest_after:?} exit={exit} detaches={:?} queued={queued:?} sent={sent:?} \
         replaced={replaced:?}",
        totals.detaches
    );

    assert!(is_newest(&active), "the newest is not active: {active:?}");
    assert_eq!(in_force, active.last().copied());
    assert_eq!(totals.detaches[GOODBYE], 1, "{:?}", totals.detaches);
    assert_eq!(exit, EXIT_CLEAN);
    assert_eq!(refused, 0, "a valid subscription was refused");
    // Nothing is left open, and whatever was sent was applied.
    assert_eq!(queued, Some(accepted));
    assert_eq!(sent, Some(active.len() as u64));
    assert_eq!(replaced, Some(accepted - active.len() as u64));
    if threads == 1 {
        assert!(active.is_sorted_by(|a, b| a < b), "{active:?}");
    }
}

#[test]
fn the_newest_of_a_flood_becomes_active_and_sigterm_is_a_goodbye() {
    flood(2_000, 1, 1);
}

#[test]
fn a_flood_from_several_threads_ends_with_the_newest_of_one() {
    flood(1_000, 4, 1);
}

#[test]
fn a_flood_of_the_largest_account_list_ends_with_the_newest() {
    flood(1_000, 2, 65_536);
}
