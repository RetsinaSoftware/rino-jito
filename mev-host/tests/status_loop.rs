//! The real `mevStatus` thread (design 21.6): its own timer slack and CPU
//! placement, a refused CPU, the attached absolute cadence with its
//! lateness, and a bounded stop in sleep, spin and pinned modes.
//!
//! The tests serialize on one lock: they identify the service thread by its
//! kernel name in `/proc/self/task`, and only one host of this binary runs
//! at a time.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use {
    common::{TestDir, attach, config, start, wait_until},
    mev_host::{Host, HostConfig, HostError, LATE_TICK_NS},
    nix::{
        sched::{CpuSet, sched_getaffinity},
        sys::prctl::get_timerslack,
        unistd::Pid,
    },
    std::{
        sync::{Mutex, MutexGuard, PoisonError},
        thread,
        time::{Duration, Instant},
    },
};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The CPUs this test thread may run on (the service inherits them).
fn inherited() -> Vec<usize> {
    let set = sched_getaffinity(Pid::from_raw(0)).unwrap();
    (0..CpuSet::count())
        .filter(|&cpu| set.is_set(cpu).unwrap())
        .collect()
}

/// CPU 24 when this thread may run there (the node1 placement), else the
/// first CPU it may run on.
fn status_cpu() -> usize {
    let cpus = inherited();
    if cpus.contains(&24) { 24 } else { cpus[0] }
}

/// Thread ids of every `mevStatus` thread of this process.
fn status_tids() -> Vec<u32> {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let comm = std::fs::read_to_string(entry.path().join("comm")).ok()?;
            (comm.trim_end() == "mevStatus")
                .then(|| entry.file_name().to_str()?.parse().ok())
                .flatten()
        })
        .collect()
}

fn the_status_tid() -> u32 {
    let tids = status_tids();
    assert_eq!(tids.len(), 1, "exactly one mevStatus thread: {tids:?}");
    tids[0]
}

/// `Cpus_allowed_list` of a task's `status` file.
fn cpus_allowed(status_path: &str) -> String {
    std::fs::read_to_string(status_path)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .unwrap()
        .trim()
        .to_string()
}

/// The kernel's own view of a thread's timer slack. Reading another
/// thread's needs `CAP_SYS_NICE`; `None` without it.
fn kernel_timer_slack(tid: u32) -> Option<u64> {
    std::fs::read_to_string(format!("/proc/{tid}/timerslack_ns"))
        .ok()
        .map(|slack| slack.trim().parse().unwrap())
}

/// Starts the service only (no socket): the thread's setup is done when
/// `start_service` returns.
fn service_only(config: HostConfig) -> std::sync::Arc<Host> {
    let host = Host::new(config).unwrap();
    host.start_service().unwrap();
    host
}

/// The attached period is refused by `Host::new` outside 1 ns to 200 µs
/// (raw limits `1..=200_000` ns), so
/// no host can start an unbounded absolute sleep; no thread is started.
#[test]
fn the_attached_period_is_admitted_up_to_200_us() {
    let _serial = serial();
    for (period, admitted) in [
        (0, false),
        (1, true),
        (100_000, true),
        (mev_host::MAX_STATUS_PERIOD_NS, true),
        (mev_host::MAX_STATUS_PERIOD_NS + 1, false),
        (u64::MAX, false),
    ] {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.timing.service_sleep_ns = period;
        match Host::new(config) {
            Ok(host) => {
                assert!(admitted, "{period}");
                host.shutdown();
            }
            Err(error) => {
                assert!(!admitted, "{period}: {error:?}");
                assert!(matches!(error, HostError::Config(_)), "{error:?}");
            }
        }
    }
    assert!(status_tids().is_empty());
}

/// The service sets a 1 ns timer slack and, when asked, a single-CPU
/// affinity, on itself alone: the starting thread keeps its own slack and
/// affinity.
#[test]
fn the_status_thread_sets_its_own_slack_and_placement_only() {
    let _serial = serial();
    let own_slack = get_timerslack().unwrap();
    let own_cpus = cpus_allowed("/proc/thread-self/status");

    for pin in [None, Some(status_cpu())] {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.status_cpu = pin;
        let host = service_only(config);
        let tid = the_status_tid();
        assert_eq!(host.status().status_timer_slack_ns, 1);
        match kernel_timer_slack(tid) {
            Some(slack) => assert_eq!(slack, 1),
            None => eprintln!("timerslack_ns of tid {tid} not readable without CAP_SYS_NICE"),
        }
        let expected = pin.map_or_else(|| own_cpus.clone(), |cpu| cpu.to_string());
        assert_eq!(
            cpus_allowed(&format!("/proc/self/task/{tid}/status")),
            expected
        );
        eprintln!("mevStatus tid {tid}: pin {pin:?}, Cpus_allowed_list {expected}");
        host.shutdown();
        assert!(status_tids().is_empty());
        // Nothing of the setup leaked to the starting thread.
        assert_eq!(get_timerslack().unwrap(), own_slack);
        assert_eq!(cpus_allowed("/proc/thread-self/status"), own_cpus);
    }
}

/// A CPU outside the inherited affinity (or past the CPU set) refuses the
/// start before anything is changed; the thread is gone, and the start can
/// be tried again on the same host, with the same outcome. A valid CPU
/// starts.
#[test]
fn a_status_cpu_outside_the_inherited_affinity_refuses_the_start() {
    let _serial = serial();
    let cpus = inherited();
    let outside = (0..CpuSet::count()).find(|cpu| !cpus.contains(cpu));
    let refused = HostError::Config("status_cpu is not in the inherited CPU affinity");
    for cpu in outside.into_iter().chain([CpuSet::count(), usize::MAX]) {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.status_cpu = Some(cpu);
        let host = Host::new(config).unwrap();
        assert_eq!(host.start_service(), Err(refused.clone()), "cpu {cpu}");
        assert!(status_tids().is_empty(), "the refused thread was joined");
        // The started flag was reset: a retry runs the setup again.
        assert_eq!(host.start_service(), Err(refused.clone()), "cpu {cpu}");
        let status = host.status();
        assert_eq!(status.status_ticks, 0);
        assert_eq!(status.status_timer_slack_ns, 0);
        host.shutdown();
    }
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.status_cpu = Some(status_cpu());
    let host = service_only(config);
    assert_eq!(host.start_service(), Err(HostError::AlreadyStarted));
    host.shutdown();
}

/// Attached, every mode: the rounds follow the absolute grid (never more
/// than one per period over a measured interval), the lateness is recorded
/// and exposed, and a requested stop ends `mevStatus` within a period plus
/// scheduling noise, not after a detached idle timeout.
#[test]
fn the_attached_cadence_is_absolute_and_stops_promptly_in_every_mode() {
    let _serial = serial();
    let cpu = status_cpu();
    for (pin, spin) in [
        (None, false),
        (None, true),
        (Some(cpu), false),
        (Some(cpu), true),
    ] {
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.status_cpu = pin;
        config.status_spin = spin;
        let period_ns = config.timing.service_sleep_ns;
        let host = start(config);
        let runner = attach(&host, &dir.socket());
        let attached_at = host.status().status_ticks;
        wait_until("100 attached rounds", || {
            host.status().status_ticks >= attached_at + 100
        });

        let begin = Instant::now();
        let ticks_begin = host.status().status_ticks;
        thread::sleep(Duration::from_millis(50));
        let ticks_end = host.status().status_ticks;
        let elapsed_ns = u64::try_from(begin.elapsed().as_nanos()).unwrap();
        let rounds = ticks_end - ticks_begin;
        // At most one deadline per period in the interval, plus the round
        // in progress at each end.
        assert!(
            rounds <= elapsed_ns / period_ns + 2,
            "pin {pin:?} spin {spin}: {rounds} rounds in {elapsed_ns} ns"
        );
        assert!(rounds > 0);

        let status = host.status();
        assert!(status.attached);
        assert!(
            status.status_late_max_ns > 0,
            "every wakeup is observed after its deadline"
        );
        // A tick is a deadline of the cadence, not a round (design 23.10):
        // a round that overran, or a late wakeup, accounts every deadline
        // it passed, so late ticks are not bounded by the rounds.
        if status.status_late_max_ns <= LATE_TICK_NS {
            assert_eq!(status.status_late_ticks, 0);
        }
        eprintln!(
            "pin {pin:?} spin {spin}: {rounds} rounds in {elapsed_ns} ns, late max {} ns, late \
             ticks {} of {}",
            status.status_late_max_ns, status.status_late_ticks, status.status_ticks
        );

        // The stop request does not unpark an absolute sleep; the next
        // deadline ends it (a spin sees the flag on its next pass).
        assert_eq!(status_tids().len(), 1);
        let stop = Instant::now();
        host.request_shutdown();
        wait_until("mevStatus to end", || status_tids().is_empty());
        let stopped_in = stop.elapsed();
        eprintln!("pin {pin:?} spin {spin}: mevStatus ended in {stopped_in:?}");
        assert!(
            stopped_in < Duration::from_secs(1),
            "pin {pin:?} spin {spin}: {stopped_in:?}"
        );
        host.join();
        drop(runner);
    }
}

/// Detached, the loop still parks: attach and a stop wake it at once, well
/// before the idle timeout.
#[test]
fn detached_the_loop_parks_and_wakes_on_request() {
    let _serial = serial();
    let dir = TestDir::new();
    let mut config = config(&dir);
    config.timing.service_idle_ns = 60_000_000_000;
    config.status_spin = true;
    let host = start(config);
    let ticks = host.status().status_ticks;
    let runner = attach(&host, &dir.socket());
    wait_until("attached rounds", || {
        host.status().status_ticks > ticks + 10
    });
    drop(runner);
    wait_until("the detach", || !host.status().attached);
    let stop = Instant::now();
    host.request_shutdown();
    wait_until("mevStatus to end", || status_tids().is_empty());
    assert!(stop.elapsed() < Duration::from_secs(10));
    host.join();
}
