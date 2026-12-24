//! The real `MevService` entry points with the process-global installation:
//! competing configured startups, a stale guard beside its successor, a
//! late `start_accepting` failure and the worker origin gate. Each test runs
//! in a child process of this test binary (`--exact` on its own name,
//! selected by `MEV_SERVICE_TEST_CHILD`), so no other test of this binary
//! shares its installation.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use {
    super::MevService,
    crate::mev::{
        MevConfig, MevError, ORIGIN_BANKING, PublisherThreads, test_fixture as common, thread_start,
    },
    arc_swap::ArcSwap,
    common::{
        DEADLINE, Greeting, TestDir, attach, attach_global, connect, greet, hello_frame, wait_until,
    },
    mev_api::{control::DetachReason, wire::BankStatus},
    mev_host::{Host, StatusSource},
    std::{
        fs::File,
        io::Write,
        os::unix::{
            fs::MetadataExt,
            net::{UnixListener, UnixStream},
        },
        path::{Path, PathBuf},
        process::Command,
        sync::{
            Arc, Barrier, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
            mpsc,
        },
        thread,
        time::{Duration, Instant},
    },
};

#[path = "delivery_tests.rs"]
mod delivery_tests;

const CHILD: &str = "MEV_SERVICE_TEST_CHILD";

/// Index of `Detach { shutdown }` in the detach totals.
const SHUTDOWN: usize = 6;

fn isolated(name: &str, body: impl FnOnce()) {
    match std::env::var(CHILD) {
        Ok(child) if child == name => body(),
        Ok(_) => {}
        Err(_) => {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!("mev::imp::service_tests::{name}"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, name)
                .status()
                .unwrap();
            assert!(status.success(), "{name} failed in its child: {status}");
        }
    }
}

/// A small valid configuration on `socket`.
fn config(socket: &Path) -> MevConfig {
    MevConfig {
        feed_rings: Some(6),
        feed_ring_bytes: 65_536,
        ..MevConfig::new(socket.to_path_buf())
    }
}

/// A small thread configuration: 4 workers, the vote worker, the BAM
/// workers and scheduler, the bundle thread, 3 x 2 handlers and the spare.
const THREADS: PublisherThreads = PublisherThreads {
    block_production_workers: 4,
    scheduler_bindings: false,
    scheduler_handler_threads: 2,
};

fn prepare(socket: &Path) -> Result<MevService, MevError> {
    prepare_with(&config(socket))
}

fn prepare_with(config: &MevConfig) -> Result<MevService, MevError> {
    prepare_with_bam_url(config, Arc::default())
}

/// [`prepare_with`] for a validator whose live BAM URL is `bam_url`.
fn prepare_with_bam_url(
    config: &MevConfig,
    bam_url: Arc<ArcSwap<Option<crate::bam_discovery::BamUrl>>>,
) -> Result<MevService, MevError> {
    MevService::prepare(
        config,
        &THREADS,
        bam_url,
        Arc::new(|| [7; 32]),
        0x4D56,
        Arc::new(AtomicBool::new(false)),
    )
}

/// The first CPU this thread may run on, from its `Cpus_allowed_list`.
fn first_allowed_cpu() -> usize {
    let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .unwrap()
        .trim();
    list.split([',', '-']).next().unwrap().parse().unwrap()
}

fn installed(service: &MevService) -> bool {
    is_installed(service.host())
}

fn is_installed(host: &Arc<Host>) -> bool {
    mev_host::global_host().is_some_and(|installed| Arc::ptr_eq(&installed, host))
}

/// A new service on `socket`, accepting, with a runner attached.
fn attached_service(socket: &Path) -> (MevService, common::Runner) {
    let service = prepare(socket).expect("a new service");
    service.start_accepting().unwrap();
    let runner = attach_global(service.host(), socket);
    (service, runner)
}

/// This process's sealed memfds (region V and its endpoints).
fn memfds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| target.to_string_lossy().starts_with("/memfd:"))
        .count()
}

/// Two configured startups racing: exactly one installs; the loser gets
/// `AlreadyInstalled`, keeps nothing (its region is released) and leaves
/// the winner installed and serving a real runner.
#[test]
fn competing_prepares_install_exactly_one() {
    isolated("competing_prepares_install_exactly_one", || {
        let baseline = memfds();
        let dirs = [TestDir::new(), TestDir::new()];
        let barrier = Arc::new(Barrier::new(2));
        let results = thread::scope(|scope| {
            let racers = dirs
                .iter()
                .map(|dir| {
                    let barrier = Arc::clone(&barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        prepare(&dir.socket())
                    })
                })
                .collect::<Vec<_>>();
            racers
                .into_iter()
                .map(|racer| racer.join().unwrap())
                .collect::<Vec<_>>()
        });
        let (winners, losers): (Vec<_>, Vec<_>) = results
            .into_iter()
            .zip(&dirs)
            .partition(|(result, _)| result.is_ok());
        assert_eq!((winners.len(), losers.len()), (1, 1));
        assert!(matches!(losers[0].0, Err(MevError::AlreadyInstalled)));
        let (winner, dir) = winners.into_iter().next().unwrap();
        let winner = winner.unwrap();
        assert!(installed(&winner));
        drop(losers);
        assert!(installed(&winner), "a loser never uninstalls the winner");
        winner.start_accepting().unwrap();
        let runner = attach(winner.host(), &dir.socket());
        assert!(winner.host().status().attached);
        drop(runner);
        drop(winner);
        assert!(!mev_host::configured());
        assert_eq!(memfds(), baseline, "no region outlives its host");
    });
}

/// A guard whose host is no longer installed (replaced by a successor)
/// stops only its own host when dropped; the successor stays installed and
/// accepting.
#[test]
fn stale_guard_never_uninstalls_its_successor() {
    isolated("stale_guard_never_uninstalls_its_successor", || {
        let (old_dir, new_dir) = (TestDir::new(), TestDir::new());
        let old = prepare(&old_dir.socket()).unwrap();
        // Another owner replaces the installation (compatibility API).
        mev_host::uninstall();
        let successor = prepare(&new_dir.socket()).unwrap();
        successor.start_accepting().unwrap();
        assert!(!installed(&old) && installed(&successor));
        drop(old);
        assert!(installed(&successor));
        assert!(mev_host::configured());
        let runner = attach(successor.host(), &new_dir.socket());
        let attached = successor.host().status();
        assert!(attached.attached && attached.generation != 0);
        // `mevDetach` reports exactly the generation it queued.
        let detach = crate::mev::admin_detach();
        assert!(detach.configured && detach.requested);
        assert_eq!(detach.generation, attached.generation);
        drop(runner);
        drop(successor);
        assert!(!mev_host::configured());
    });
}

/// `start_accepting` failing after `prepare` (the socket is owned by a live
/// listener): the error is returned, and dropping the guard removes only
/// its own installation and threads; the other listener's socket is left
/// in place and still accepts.
#[test]
fn late_accept_failure_cleans_up_only_its_own() {
    isolated("late_accept_failure_cleans_up_only_its_own", || {
        let dir = TestDir::new();
        let socket = dir.socket();
        let listener = UnixListener::bind(&socket).unwrap();
        let service = prepare(&socket).unwrap();
        assert!(service.start_accepting().is_err());
        assert!(!service.host().status().accepting);
        drop(service);
        assert!(!mev_host::configured());
        assert!(mev_host::global_host().is_none());
        let _client = UnixStream::connect(&socket).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        // A later configured startup in this process can install again.
        let next_dir = TestDir::new();
        let next = prepare(&next_dir.socket()).unwrap();
        next.start_accepting().unwrap();
        drop(next);
    });
}

/// `--mev-status-cpu` / `--mev-status-spin` reach the real `mevStatus`
/// (design 21.6): a CPU outside the inherited affinity fails `prepare` and
/// leaves nothing installed, and a later startup in the same process can
/// install; an allowed CPU with spin starts, and `mevStatus` reports its
/// 1 ns timer slack and its cadence through the admin status.
#[test]
fn status_cpu_and_spin_reach_the_status_thread() {
    isolated("status_cpu_and_spin_reach_the_status_thread", || {
        let dir = TestDir::new();
        let refused = MevConfig {
            status_cpu: Some(usize::MAX),
            ..config(&dir.socket())
        };
        let error = prepare_with(&refused).err().unwrap();
        assert!(
            matches!(&error, MevError::Host(text) if text.contains("status_cpu")),
            "{error:?}"
        );
        assert!(!mev_host::configured());
        assert!(mev_host::global_host().is_none());

        let dir = TestDir::new();
        let pinned = MevConfig {
            status_cpu: Some(first_allowed_cpu()),
            status_spin: true,
            ..config(&dir.socket())
        };
        let service = prepare_with(&pinned).unwrap();
        service.start_accepting().unwrap();
        let runner = attach(service.host(), &dir.socket());
        let ticks = service.host().status().status_ticks;
        common::wait_until("attached rounds", || {
            service.host().status().status_ticks > ticks + 10
        });
        let status = crate::mev::admin_status();
        assert!(status.configured && status.attached);
        assert_eq!(status.status_timer_slack_ns, 1);
        assert!(status.status_late_max_ns > 0);
        drop(runner);
        drop(service);
        assert!(!mev_host::configured());
    });
}

/// Design 24.2 through the real `prepare`: the host is created with the
/// derived ring count of its thread configuration (the 60-ring floor for a
/// small one, the estimate for a 96-CPU one), and with an explicit count as
/// given, also when it is the old default of 64 and below the estimate.
#[test]
fn prepare_creates_the_planned_feed_rings() {
    isolated("prepare_creates_the_planned_feed_rings", || {
        let large = PublisherThreads {
            scheduler_handler_threads: 24,
            ..THREADS
        };
        // 4 workers + vote + 8 BAM + BAM scheduler + bundle + deshred + 3 x 24 + 8.
        assert_eq!(large.pool_ring_estimate(), 96);
        let rings = |feed_rings: Option<u32>, threads: &PublisherThreads| {
            let dir = TestDir::new();
            let config = MevConfig {
                feed_rings,
                feed_ring_bytes: 4096,
                ..MevConfig::new(dir.socket())
            };
            // Rings this small are far below the region budget: the count
            // asked for is the one created.
            let plan = config.feed_ring_plan(threads);
            let service = MevService::prepare(
                &config,
                threads,
                Arc::default(),
                Arc::new(|| [7; 32]),
                0x4D56,
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
            let created = service.host().status().feed_rings;
            assert_eq!(created, plan.total);
            assert_eq!(crate::mev::admin_status().feed_rings, created);
            drop(service);
            assert!(!mev_host::configured());
            (created, plan.undersized())
        };
        assert_eq!(rings(None, &THREADS), (64, false));
        assert_eq!(rings(None, &large), (100, false));
        assert_eq!(rings(Some(64), &large), (64, true));
        assert_eq!(rings(Some(64), &THREADS), (64, false));
        assert_eq!(rings(Some(4), &THREADS), (4, true));
        assert_eq!(rings(Some(200), &large), (200, false));
    });
}

/// Design 24.2, the region budget, on the selector `prepare` uses, with the
/// runner's default 16 GiB and by arithmetic only (no region is created).
/// A derived count is the largest from 64 up to the count asked for whose
/// V, as `mev-api` lays it out, is within the budget: V of the selected
/// count fits and, when the count was lowered, V of one ring more does not.
/// An explicit count is selected as given. If 64 rings do not fit,
/// automatic sizing refuses.
#[test]
fn the_selector_keeps_a_derived_count_within_the_region_budget() {
    use {
        super::{FeedRingRefusal, select_feed_rings},
        mev_api::layout::{Layout, RunnerLayoutLimits},
    };
    const MIB: u64 = 1 << 20;
    let budget = RunnerLayoutLimits::default().max_region_bytes;
    assert_eq!(budget, 16 << 30);
    let config = |feed_rings: Option<u32>, feed_ring_bytes: u64| MevConfig {
        feed_rings,
        feed_ring_bytes,
        ..MevConfig::new("/tmp/mev.sock".into())
    };
    // The real layout's V.
    let v_bytes = |rings: u32, feed_ring_bytes: u64| {
        Layout::new(&config(None, feed_ring_bytes).layout_with(rings))
            .unwrap()
            .v_bytes()
    };
    let threads = |workers: usize, handlers: usize| PublisherThreads {
        block_production_workers: workers,
        scheduler_bindings: false,
        scheduler_handler_threads: handlers,
    };
    // Pool estimates 30, 96, 1019 and 1023: totals 64, 100, 1023 and 1024.
    let (floor, ordinary, asks_1023, saturated) = (
        threads(4, 2),
        threads(4, 24),
        threads(63, 312),
        threads(64, 313),
    );
    let over = |v_bytes: u64| -> Result<u32, FeedRingRefusal> {
        Err(FeedRingRefusal::FloorOverBudget(v_bytes))
    };

    // 1023 x 16 MiB fit and 1024 are 10 MiB over; 63 x 256 MiB fit and 64
    // are 10 MiB over.
    assert_eq!(v_bytes(1023, 16 * MIB), budget - 6 * MIB);
    assert_eq!(v_bytes(1024, 16 * MIB), budget + 10 * MIB);
    assert_eq!(v_bytes(63, 256 * MIB), budget - 246 * MIB);
    assert_eq!(v_bytes(64, 256 * MIB), budget + 10 * MIB);

    for (feed_rings, feed_ring_bytes, threads, expected) in [
        // Derived, within the budget: the count asked for.
        (None, 16 * MIB, &floor, Ok(64)),
        (None, 16 * MIB, &ordinary, Ok(100)),
        (None, 16 * MIB, &asks_1023, Ok(1023)),
        (None, 32 * MIB, &ordinary, Ok(100)),
        // Derived, lowered.
        (None, 16 * MIB, &saturated, Ok(1023)),
        (None, 32 * MIB, &saturated, Ok(511)),
        (None, 32 * MIB, &asks_1023, Ok(511)),
        // Derived, the minimum over the budget: refused, whatever is asked.
        (None, 256 * MIB, &floor, over(budget + 10 * MIB)),
        (None, 256 * MIB, &saturated, over(budget + 10 * MIB)),
        // Explicit: as given, over the budget too.
        (Some(1024), 16 * MIB, &saturated, Ok(1024)),
        (Some(512), 32 * MIB, &ordinary, Ok(512)),
        (Some(64), 256 * MIB, &saturated, Ok(64)),
        (Some(63), 256 * MIB, &floor, Ok(63)),
        // No layout (the region size overflows): not a budget refusal.
        (None, 1 << 62, &ordinary, Err(FeedRingRefusal::Layout)),
        (Some(64), 1 << 62, &ordinary, Err(FeedRingRefusal::Layout)),
    ] {
        let config = config(feed_rings, feed_ring_bytes);
        let requested = config.feed_ring_plan(threads);
        let selected = select_feed_rings(&config, &requested, budget);
        let row = format!("{feed_rings:?} x {feed_ring_bytes} for {requested:?}");
        assert_eq!(selected.map(|(total, _)| total), expected, "{row}");
        let Ok((total, selected_v_bytes)) = selected else {
            continue;
        };
        assert_eq!(config.validate(false), Ok(()), "{row}");
        assert_eq!(selected_v_bytes, v_bytes(total, feed_ring_bytes), "{row}");
        if feed_rings.is_some() {
            assert_eq!(total, requested.total, "{row}");
        } else {
            assert!((64..=requested.total).contains(&total), "{row}");
            assert!(selected_v_bytes <= budget, "{row}");
            if total < requested.total {
                assert!(v_bytes(total + 1, feed_ring_bytes) > budget, "{row}");
            }
        }
    }
}

/// Design 24.2 through the real `prepare`: with 256 MiB rings the smallest
/// automatic count does not fit the runner's default region, for a small
/// and for a large thread configuration, and `prepare` fails with the error
/// naming both remedies before anything exists: no region, no installed
/// host, no socket. An invalid layout stays the existing error. A later
/// startup in the same process installs as usual.
#[test]
fn automatic_sizing_refuses_before_anything_is_created() {
    isolated(
        "automatic_sizing_refuses_before_anything_is_created",
        || {
            let large = PublisherThreads {
                scheduler_handler_threads: 24,
                ..THREADS
            };
            let dir = TestDir::new();
            let memfds_before = memfds();
            let refused = |feed_ring_bytes: u64, threads: &PublisherThreads| {
                let config = MevConfig {
                    feed_ring_bytes,
                    ..MevConfig::new(dir.socket())
                };
                let error = MevService::prepare(
                    &config,
                    threads,
                    Arc::default(),
                    Arc::new(|| [7; 32]),
                    0x4D56,
                    Arc::new(AtomicBool::new(false)),
                )
                .err()
                .unwrap();
                assert!(!mev_host::configured());
                assert!(!mev_host::enabled());
                assert!(mev_host::global_host().is_none());
                assert_eq!(memfds(), memfds_before);
                assert!(!dir.socket().exists());
                error
            };
            let over_budget = MevError::Config(super::FEED_RINGS_OVER_BUDGET);
            // Both remedies, by the flags an operator sets.
            for remedy in [
                "--mev-feed-ring-bytes",
                "--mev-feed-rings",
                "--max-region-bytes",
            ] {
                assert!(super::FEED_RINGS_OVER_BUDGET.contains(remedy));
            }
            assert_eq!(refused(256 << 20, &THREADS), over_budget);
            assert_eq!(refused(256 << 20, &large), over_budget);
            assert_eq!(
                refused(3 << 20, &THREADS),
                MevError::Config("--mev-feed-rings / --mev-feed-ring-bytes")
            );

            let service = prepare(&dir.socket()).unwrap();
            assert!(installed(&service));
            service.start_accepting().unwrap();
            drop(service);
            assert!(!mev_host::configured());
        },
    );
}

/// A host callback that keeps its thread until the test releases it.
struct Stall {
    /// Sends the `/proc` directory of the stuck thread.
    entered: mpsc::Sender<PathBuf>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Stall {
    fn new() -> (Self, mpsc::Receiver<PathBuf>, mpsc::Sender<()>) {
        let (entered, arrived) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let stall = Self {
            entered,
            release: Mutex::new(released),
        };
        (stall, arrived, release)
    }

    fn hold(&self) {
        let task = std::fs::read_link("/proc/thread-self").unwrap();
        self.entered.send(Path::new("/proc").join(task)).unwrap();
        let _ = self.release.lock().unwrap().recv_timeout(DEADLINE);
    }
}

impl StatusSource for Stall {
    fn bank_status(&self) -> Option<BankStatus> {
        self.hold();
        None
    }
}

/// A status source whose destructor keeps its thread.
struct StallOnDrop(Stall);

impl StatusSource for StallOnDrop {
    fn bank_status(&self) -> Option<BankStatus> {
        None
    }
}

impl Drop for StallOnDrop {
    fn drop(&mut self) {
        self.0.hold();
    }
}

/// The warning of a teardown that overran, up to its figure.
const OVERRUN: &str = "mev host: shutdown overran its 2 s deadline: shutdown_elapsed_ns=";

/// The overrun warnings logged. The logger is the process's, so only a child
/// of [`isolated`] may install it.
struct Overruns(Mutex<Vec<String>>);

static OVERRUNS: Overruns = Overruns(Mutex::new(Vec::new()));

impl log::Log for Overruns {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        let line = record.args().to_string();
        if record.level() == log::Level::Warn && line.starts_with(OVERRUN) {
            self.0.lock().unwrap().push(line);
        }
    }

    fn flush(&self) {}
}

fn capture_overruns() {
    log::set_logger(&OVERRUNS).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
}

fn take_overruns() -> Vec<String> {
    std::mem::take(&mut *OVERRUNS.0.lock().unwrap())
}

const DEADLINE_NS: i64 = 2_000_000_000;

/// Drops `service`, which must return at the 2 s deadline counted from
/// `origin`, inside the 2.5 s of the detach bound.
fn drop_at_the_deadline_of(origin: Instant, service: MevService) {
    let (done, returned) = mpsc::channel();
    thread::spawn(move || {
        drop(service);
        let _ = done.send(origin.elapsed());
    });
    let took = returned.recv_timeout(DEADLINE).expect("the drop returns");
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_millis(2_500),
        "{took:?}"
    );
}

/// `shutdown_incomplete`, `shutdown_outstanding_pins`,
/// `shutdown_detached_threads` and `shutdown_elapsed_ns` of the last
/// datapoint, the final one. Those before it carry no elapsed time.
fn final_datapoint(host: &Host) -> (bool, i64, i64, i64) {
    let samples = host.feed_samples();
    let (last, periodic) = samples.split_last().expect("a datapoint");
    assert!(
        periodic
            .iter()
            .all(|sample| sample.shutdown_elapsed_ns == 0),
        "{samples:?}"
    );
    (
        last.shutdown_incomplete,
        last.shutdown_outstanding_pins,
        last.shutdown_detached_threads,
        last.shutdown_elapsed_ns,
    )
}

/// The final datapoint of a teardown that overran, and one warning with the
/// same elapsed time. Returns the datapoint, its incomplete flag checked
/// against its two counts.
fn overran(host: &Host) -> (bool, i64, i64, i64) {
    let reported = final_datapoint(host);
    let (incomplete, pins, detached, elapsed_ns) = reported;
    assert_eq!(incomplete, pins > 0 || detached > 0, "{reported:?}");
    assert!(elapsed_ns > DEADLINE_NS, "{reported:?}");
    wait_until("the overrun warning", || {
        !OVERRUNS.0.lock().unwrap().is_empty()
    });
    assert_eq!(take_overruns(), [format!("{OVERRUN}{elapsed_ns}")]);
    reported
}

/// The R of `runner`'s session, and the blocks allocated to it now.
fn r_of(runner: &common::Runner) -> (File, u64) {
    let r = File::from(runner.r_fd.try_clone().unwrap());
    let blocks = r.metadata().unwrap().blocks();
    assert!(blocks > 0);
    (r, blocks)
}

/// A real service whose `mevSession` is stuck in the identity source while it
/// prepares a Welcome. With `old`, a session was attached before that.
struct StuckWelcome {
    service: MevService,
    host: Arc<Host>,
    /// The `/proc` directory of the stuck thread.
    task: PathBuf,
    release: mpsc::Sender<()>,
    /// The attached session's runner, and its R.
    old: Option<(common::Runner, File, u64)>,
    candidate: UnixStream,
    dir: TestDir,
}

impl StuckWelcome {
    fn new(status_spin: bool, old: bool, exit: Arc<AtomicBool>) -> Self {
        let dir = TestDir::new();
        let (stall, entered, release) = Stall::new();
        let calls = AtomicUsize::new(0);
        let service = MevService::prepare(
            &MevConfig {
                status_spin,
                ..config(&dir.socket())
            },
            &THREADS,
            Arc::default(),
            Arc::new(move || {
                if calls.fetch_add(1, SeqCst) == usize::from(old) {
                    stall.hold();
                }
                [7; 32]
            }),
            0x4D56,
            exit,
        )
        .unwrap();
        let host = Arc::clone(service.host());
        host.capture_feed_samples();
        service.start_accepting().unwrap();
        let old = old.then(|| {
            let runner = attach(&host, &dir.socket());
            let (r, blocks) = r_of(&runner);
            // Past the attach interval, so the next Hello is welcomed.
            thread::sleep(Duration::from_millis(1_050));
            (runner, r, blocks)
        });
        let mut candidate = connect(&dir.socket());
        candidate.write_all(&hello_frame()).unwrap();
        let task = entered.recv_timeout(DEADLINE).unwrap();
        Self {
            service,
            host,
            task,
            release,
            old,
            candidate,
            dir,
        }
    }
}

/// `mevStatus` stuck in the status source with the session pinned: the drop
/// returns with the final datapoint out, marked and counting that pin. The
/// thread adds nothing when it resumes, and R is never released.
fn stuck_status_source(status_spin: bool) {
    let dir = TestDir::new();
    let service = prepare_with(&MevConfig {
        status_spin,
        ..config(&dir.socket())
    })
    .unwrap();
    let host = Arc::clone(service.host());
    host.capture_feed_samples();
    service.start_accepting().unwrap();
    let runner = attach(&host, &dir.socket());
    let (r, blocks) = r_of(&runner);
    let (stall, entered, release) = Stall::new();
    host.set_status_source(Some(Arc::new(stall)));
    let task = entered.recv_timeout(DEADLINE).unwrap();

    drop_at_the_deadline_of(Instant::now(), service);
    assert!(task.exists(), "still stuck");
    let reported = overran(&host);
    assert_eq!(reported.1, 1, "spin {status_spin}");
    // `mevSession` gives up on the pin at the same deadline as the drop, so
    // it may be detached too.
    assert!((1..=2).contains(&reported.2), "{reported:?}");

    release.send(()).unwrap();
    wait_until("mevStatus to exit", || !task.exists());
    assert_eq!(final_datapoint(&host), reported, "spin {status_spin}");
    assert_eq!(take_overruns(), Vec::<String>::new());
    drop(runner);
    assert_eq!(r.metadata().unwrap().blocks(), blocks);
}

/// `mevSession` stuck in the identity source, with no session yet (no pins),
/// or with one a publisher is inside a tap of (one pin, which the drop counts
/// itself). The tap is left before the thread resumes, and that session's R
/// stays all the same.
fn stuck_identity_source(status_spin: bool, old: bool) {
    let case = format!("spin {status_spin}, old session {old}");
    let stuck = StuckWelcome::new(status_spin, old, Arc::new(AtomicBool::new(false)));
    let host = Arc::clone(&stuck.host);
    let mut publisher = host.publisher();
    let tap = old.then(|| publisher.tap().unwrap());

    drop_at_the_deadline_of(Instant::now(), stuck.service);
    let reported = overran(&host);
    assert_eq!((reported.1, reported.2), (i64::from(old), 1), "{case}");

    drop(tap);
    stuck.release.send(()).unwrap();
    wait_until("mevSession to exit", || !stuck.task.exists());
    assert_eq!(final_datapoint(&host), reported, "{case}");
    assert_eq!(take_overruns(), Vec::<String>::new(), "{case}");
    drop(stuck.candidate);
    if let Some((runner, r, blocks)) = stuck.old {
        drop(runner);
        assert_eq!(r.metadata().unwrap().blocks(), blocks, "{case}");
    }
}

#[test]
fn drop_does_not_wait_for_a_stuck_thread() {
    isolated("drop_does_not_wait_for_a_stuck_thread", || {
        capture_overruns();
        for status_spin in [false, true] {
            stuck_status_source(status_spin);
            for old in [false, true] {
                stuck_identity_source(status_spin, old);
            }
        }
    });
}

/// The deadline starts at the first request to stop, a direct one or the
/// replay exit flag. A repeated request, a service thread that only gets
/// round to it later and the drop of the service later still do not move it.
#[test]
fn the_deadline_counts_from_the_first_request_to_stop() {
    isolated("the_deadline_counts_from_the_first_request_to_stop", || {
        capture_overruns();
        for (status_spin, by_flag) in [(false, false), (false, true), (true, false), (true, true)] {
            let case = format!("spin {status_spin}, exit flag {by_flag}");
            let exit = Arc::new(AtomicBool::new(false));
            let stuck = StuckWelcome::new(status_spin, true, Arc::clone(&exit));
            let host = Arc::clone(&stuck.host);
            let mut publisher = host.publisher();
            let tap = publisher.tap().unwrap();

            let origin = Instant::now();
            let at = |ms| thread::sleep(Duration::from_millis(ms).saturating_sub(origin.elapsed()));
            if by_flag {
                exit.store(true, SeqCst);
            } else {
                host.request_shutdown();
            }
            at(450);
            host.request_shutdown();
            at(700);
            stuck.release.send(()).unwrap();
            wait_until("the session to be detached", || {
                host.status().totals.detaches[SHUTDOWN] == 1
            });
            at(950);

            drop_at_the_deadline_of(origin, stuck.service);
            assert_eq!(overran(&host).1, 1, "{case}");
            drop(tap);
            let (runner, r, blocks) = stuck.old.unwrap();
            drop((stuck.candidate, runner));
            assert_eq!(r.metadata().unwrap().blocks(), blocks, "{case}");
        }
    });
}

/// `mevSession` gets to its check after the deadline, when the last tap has
/// been left, and the service is dropped after that: nothing is held and
/// nothing has to be detached, so the teardown is complete, the tap is in the
/// final datapoint and R is released. It is still reported as late.
#[test]
fn a_late_check_that_finds_nothing_held_is_exact() {
    isolated("a_late_check_that_finds_nothing_held_is_exact", || {
        capture_overruns();
        for status_spin in [false, true] {
            let stuck = StuckWelcome::new(status_spin, true, Arc::new(AtomicBool::new(false)));
            let host = Arc::clone(&stuck.host);
            let mut publisher = host.publisher();
            let tap = publisher.tap().unwrap();

            let origin = Instant::now();
            let at = |ms| thread::sleep(Duration::from_millis(ms).saturating_sub(origin.elapsed()));
            host.request_shutdown();
            at(2_050);
            drop(tap);
            at(2_120);
            stuck.release.send(()).unwrap();
            wait_until("mevSession to exit", || !stuck.task.exists());
            at(2_252);
            assert!(
                host.feed_samples()
                    .iter()
                    .all(|sample| sample.shutdown_elapsed_ns == 0),
                "no final datapoint before the drop"
            );
            drop(stuck.service);

            let reported = overran(&host);
            assert_eq!((reported.1, reported.2), (0, 0), "spin {status_spin}");
            // Late, but not incomplete.
            assert!(mev_host::global_host().is_none(), "spin {status_spin}");
            assert_eq!(host.feed_samples().last().unwrap().taps, 1);
            let (runner, r, _) = stuck.old.unwrap();
            drop((stuck.candidate, runner));
            assert_eq!(r.metadata().unwrap().blocks(), 0, "spin {status_spin}");
        }
    });
}

/// Replay stops the host before the service is dropped. `mevStatus` drops the
/// status source as it ends all the same, so a destructor that stalls holds
/// that thread, and a drop of the service only until the deadline: the thread
/// is then detached and the final datapoint says so. If the destructor
/// returns at 2.252 s and the service is dropped only afterwards, the thread
/// is joined and the datapoint is complete. Either way it comes with the drop,
/// is past the deadline and is warned about once.
#[test]
fn a_source_is_dropped_by_the_status_thread_after_a_replay_stop() {
    isolated(
        "a_source_is_dropped_by_the_status_thread_after_a_replay_stop",
        || {
            capture_overruns();
            for (status_spin, let_go) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                let case = format!("spin {status_spin}, let go {let_go}");
                let dir = TestDir::new();
                let service = prepare_with(&MevConfig {
                    status_spin,
                    ..config(&dir.socket())
                })
                .unwrap();
                let host = Arc::clone(service.host());
                host.capture_feed_samples();
                let (stall, entered, release) = Stall::new();
                host.set_status_source(Some(Arc::new(StallOnDrop(stall))));

                let origin = Instant::now();
                host.config().exit.as_ref().unwrap().store(true, SeqCst);
                let task = entered.recv_timeout(DEADLINE).unwrap();
                let name = std::fs::read_to_string(task.join("comm")).unwrap();
                assert_eq!(name.trim(), "mevStatus");
                assert!(host.feed_samples().is_empty(), "{case}: not dropped yet");

                if let_go {
                    thread::sleep(Duration::from_millis(2_252).saturating_sub(origin.elapsed()));
                    release.send(()).unwrap();
                    wait_until("mevStatus to exit", || !task.exists());
                    assert!(host.feed_samples().is_empty(), "{case}: not dropped yet");
                    drop(service);
                } else {
                    drop_at_the_deadline_of(origin, service);
                    assert!(task.exists(), "{case}: still stuck");
                }
                let reported = overran(&host);
                assert_eq!((reported.1, reported.2), (0, i64::from(!let_go)), "{case}");
                if !let_go {
                    release.send(()).unwrap();
                    wait_until("mevStatus to exit", || !task.exists());
                }
                assert_eq!(final_datapoint(&host), reported, "{case}");
                assert_eq!(host.feed_samples().len(), 1, "{case}");
                assert_eq!(take_overruns(), Vec::<String>::new(), "{case}");
            }
        },
    );
}

/// `mevStatus` stalls as soon as its start has succeeded, before its first
/// step. The service has its stream of datapoints all the same: the drop
/// returns at the deadline with the one final datapoint out, marked for the
/// detached thread, before that thread has run at all.
#[test]
fn drop_reports_a_status_thread_stalled_at_its_start() {
    isolated("drop_reports_a_status_thread_stalled_at_its_start", || {
        capture_overruns();
        for status_spin in [false, true] {
            let dir = TestDir::new();
            let (release, stalled) = mpsc::channel();
            mev_host::stall_next_status_start(stalled);
            let service = prepare_with(&MevConfig {
                status_spin,
                ..config(&dir.socket())
            })
            .unwrap();
            let host = Arc::clone(service.host());
            host.capture_feed_samples();

            let origin = Instant::now();
            drop_at_the_deadline_of(origin, service);
            assert_eq!(host.feed_samples().len(), 1, "spin {status_spin}");
            let reported = overran(&host);
            assert_eq!((reported.1, reported.2), (0, 1), "spin {status_spin}");

            thread::sleep(Duration::from_millis(3_200).saturating_sub(origin.elapsed()));
            assert!(is_installed(&host), "spin {status_spin}");
            release.send(()).unwrap();
            // Left: this reference and the installation's.
            wait_until("mevStatus to exit", || Arc::strong_count(&host) == 2);
            assert_eq!(host.feed_samples().len(), 1, "spin {status_spin}");
            assert_eq!(final_datapoint(&host), reported);
            assert_eq!(take_overruns(), Vec::<String>::new());
        }
    });
}

/// Another owner's host is uninstalled and, with that its last reference,
/// destroyed, which stalls. The gate lock is not held for it, so dropping a
/// service, which takes that lock, does not wait.
#[test]
fn drop_does_not_wait_for_another_host_being_destroyed() {
    isolated(
        "drop_does_not_wait_for_another_host_being_destroyed",
        || {
            let (dir, other_dir) = (TestDir::new(), TestDir::new());
            let service = prepare(&dir.socket()).unwrap();
            let host = Arc::clone(service.host());
            host.capture_feed_samples();
            let other = Host::new(common::config(&other_dir)).unwrap();
            let (stall, entered, release) = Stall::new();
            other.set_status_source(Some(Arc::new(StallOnDrop(stall))));
            mev_host::install(&other);
            drop(other);
            let uninstall = thread::spawn(mev_host::uninstall);
            entered.recv_timeout(DEADLINE).unwrap();

            let (done, returned) = mpsc::channel();
            thread::spawn(move || {
                drop(service);
                let _ = done.send(());
            });
            returned
                .recv_timeout(Duration::from_millis(2_500))
                .expect("the drop returns");
            let reported = final_datapoint(&host);
            assert_eq!((reported.0, reported.1, reported.2), (false, 0, 0));
            release.send(()).unwrap();
            uninstall.join().unwrap();
        },
    );
}

/// A publisher `with_publisher` handed out for the service's host, still in
/// use after the drop of the service, starts no tap any more: while that host
/// stays installed because its shutdown was incomplete, and once a new service
/// has taken its place. `mevSession` is stuck, so the session stays mapped
/// throughout; a tap is only looked at for being there.
#[test]
fn a_removed_hosts_publisher_starts_no_tap() {
    isolated("a_removed_hosts_publisher_starts_no_tap", || {
        for status_spin in [false, true] {
            let stuck = StuckWelcome::new(status_spin, true, Arc::new(AtomicBool::new(false)));
            let host = Arc::clone(&stuck.host);
            let service = stuck.service;
            let next_dir = TestDir::new();
            let case = format!("spin {status_spin}");

            mev_host::with_publisher(|publisher| {
                assert!(Arc::ptr_eq(publisher.host(), &host));
                assert!(publisher.tap().is_some(), "{case}: before the drop");
                drop(service);
                assert!(is_installed(&host), "{case}: removed though incomplete");
                assert!(publisher.tap().is_none(), "{case}: retained");
                let next = prepare(&next_dir.socket()).unwrap();
                assert!(installed(&next), "{case}");
                assert!(publisher.tap().is_none(), "{case}: replaced");
            })
            .unwrap();

            stuck.release.send(()).unwrap();
            wait_until("mevSession to exit", || !stuck.task.exists());
            drop((stuck.candidate, stuck.old));
        }
    });
}

/// While a tap holds the session, the drop of the service waits with its host
/// still installed and both gates closed, and no other service can be
/// prepared, as none can beside a running one. The host is removed if the tap
/// is left in time, and stays installed if the deadline passes first.
#[test]
fn the_host_stays_installed_and_closed_while_it_drains() {
    isolated(
        "the_host_stays_installed_and_closed_while_it_drains",
        || {
            for left_in_time in [true, false] {
                let case = format!("tap left in time: {left_in_time}");
                let dir = TestDir::new();
                let (service, runner) = attached_service(&dir.socket());
                let host = Arc::clone(service.host());
                let mut holder = host.publisher();
                let tap = holder.tap().unwrap();
                let refused = || matches!(prepare(&dir.socket()), Err(MevError::AlreadyInstalled));
                assert!(refused(), "{case}: beside a running service");

                let dropping = thread::spawn(move || drop(service));
                // Counted once `mevSession` has cleared the session, which it
                // then waits for the tap to let go of.
                wait_until("the shutdown detach", || {
                    host.status().totals.detaches[SHUTDOWN] == 1
                });
                assert!(
                    mev_host::global_host().is_some_and(|installed| Arc::ptr_eq(&installed, &host)),
                    "{case}: removed before it drained"
                );
                assert!(mev_host::configured(), "{case}");
                assert_eq!(
                    (mev_host::enabled(), host.is_active()),
                    (false, false),
                    "{case}"
                );
                let admitted = mev_host::with_publisher(|publisher| publisher.tap().is_some());
                assert_eq!(admitted, Some(false), "{case}");
                assert!(refused(), "{case}: beside a draining service");
                assert!(!dropping.is_finished(), "{case}: did not wait for the tap");

                let still_held = if left_in_time {
                    drop(tap);
                    None
                } else {
                    Some(tap)
                };
                wait_until("the drop to return", || dropping.is_finished());
                dropping.join().unwrap();
                assert_eq!(is_installed(&host), !left_in_time, "{case}");
                assert_eq!(mev_host::configured(), !left_in_time, "{case}");
                drop(still_held);
                drop(runner);
            }
        },
    );
}

/// A control: a host installed over one that is draining keeps the
/// installation and the open hook gate when the drop of the old service gives
/// up at its deadline.
#[test]
fn a_successor_installed_during_a_drain_is_left_alone() {
    isolated("a_successor_installed_during_a_drain_is_left_alone", || {
        let (old_dir, new_dir) = (TestDir::new(), TestDir::new());
        let (service, old_runner) = attached_service(&old_dir.socket());
        let old = Arc::clone(service.host());
        let mut holder = old.publisher();
        let tap = holder.tap().unwrap();
        let successor = common::start(common::config(&new_dir));

        let origin = Instant::now();
        let dropping = thread::spawn(move || drop(service));
        wait_until("the shutdown detach", || {
            old.status().totals.detaches[SHUTDOWN] == 1
        });
        mev_host::install(&successor);
        let new_runner = attach_global(&successor, &new_dir.socket());
        wait_until("the drop to return", || dropping.is_finished());
        dropping.join().unwrap();
        assert!(origin.elapsed() >= Duration::from_secs(2));

        assert!(
            mev_host::global_host().is_some_and(|installed| Arc::ptr_eq(&installed, &successor))
        );
        assert!(mev_host::configured() && mev_host::enabled() && successor.is_active());
        let admitted = mev_host::with_publisher(|publisher| publisher.tap().is_some());
        assert_eq!(admitted, Some(true));

        drop(tap);
        mev_host::uninstall();
        successor.shutdown();
        drop((old_runner, new_runner));
    });
}

/// A drop that gives up on a pinned session leaves its host installed:
/// configured, detached and closed, with the one final datapoint marked
/// incomplete. A new service on the same path replaces it while the pin is
/// still held, and nothing the old host does afterwards reaches the new one.
#[test]
fn a_new_service_replaces_a_host_that_stopped_incomplete() {
    isolated(
        "a_new_service_replaces_a_host_that_stopped_incomplete",
        || {
            let (dir, spare_dir) = (TestDir::new(), TestDir::new());
            let (service, old_runner) = attached_service(&dir.socket());
            let old = Arc::clone(service.host());
            old.capture_feed_samples();
            let mut holder = old.publisher();
            let tap = holder.tap().unwrap();

            drop_at_the_deadline_of(Instant::now(), service);

            assert!(is_installed(&old), "removed though incomplete");
            assert!(mev_host::configured());
            let status = crate::mev::admin_status();
            assert_eq!((status.configured, status.attached), (true, false));
            let detach = crate::mev::admin_detach();
            assert_eq!((detach.configured, detach.requested), (true, false));
            assert_eq!((mev_host::enabled(), old.is_active()), (false, false));
            let admitted = mev_host::with_publisher(|publisher| publisher.tap().is_some());
            assert_eq!(admitted, Some(false));
            // Only a new service replaces it: the raw installation still wants
            // the place vacant.
            let spare = Host::new(common::config(&spare_dir)).unwrap();
            assert!(!mev_host::install_if_vacant(&spare));
            let reported = final_datapoint(&old);
            assert!(reported.0 && reported.1 >= 1, "{reported:?}");

            let (next, runner) = attached_service(&dir.socket());
            let successor = || {
                let status = next.host().status();
                assert!(installed(&next) && mev_host::configured() && mev_host::enabled());
                assert!(next.host().is_active() && status.attached);
                assert_eq!(status.generation, runner.generation);
            };
            successor();

            drop(tap);
            old.join();
            successor();
            assert_eq!(final_datapoint(&old), reported, "one final datapoint");
            let admitted = mev_host::with_publisher(|publisher| publisher.tap().is_some());
            assert_eq!(admitted, Some(true));

            drop(next);
            assert!(!mev_host::configured());
            drop((old_runner, runner));
        },
    );
}

/// What became of the shutdown does not depend on anyone reading it: with no
/// logger and no capture of datapoints, a host that stopped incomplete stays
/// installed after its pin is let go and it is joined again, and is still
/// replaced by a new service.
#[test]
fn an_incomplete_stop_is_remembered_with_nobody_reading_it() {
    isolated(
        "an_incomplete_stop_is_remembered_with_nobody_reading_it",
        || {
            assert!(!log::log_enabled!(log::Level::Error));
            assert!(!log::log_enabled!(
                target: "solana_mev_host::metrics",
                log::Level::Info
            ));
            let dir = TestDir::new();
            let (service, old_runner) = attached_service(&dir.socket());
            let old = Arc::clone(service.host());
            let mut holder = old.publisher();
            let tap = holder.tap().unwrap();
            drop_at_the_deadline_of(Instant::now(), service);

            drop(tap);
            old.join();

            assert!(is_installed(&old), "removed though it stopped incomplete");
            let (next, runner) = attached_service(&dir.socket());
            assert!(installed(&next));
            drop(next);
            drop((old_runner, runner));
        },
    );
}

/// A host can have stopped incomplete before its guard is dropped. A new
/// service replaces it all the same, and the late drop of the old guard
/// leaves the new one alone.
#[test]
fn a_late_drop_of_a_replaced_guard_leaves_the_new_service() {
    isolated(
        "a_late_drop_of_a_replaced_guard_leaves_the_new_service",
        || {
            let dir = TestDir::new();
            let (service, old_runner) = attached_service(&dir.socket());
            let old = Arc::clone(service.host());
            let mut holder = old.publisher();
            let tap = holder.tap().unwrap();
            old.shutdown();

            let (next, runner) = attached_service(&dir.socket());
            drop(service);

            assert!(installed(&next));
            assert!(mev_host::configured() && mev_host::enabled());
            assert!(next.host().is_active());
            drop(tap);
            drop(next);
            drop((old_runner, runner));
        },
    );
}

/// A control: only a service's own installation gives way. A host installed
/// directly stays its owner's to remove, however its shutdown went.
#[test]
fn a_directly_installed_host_that_stopped_incomplete_is_not_replaced() {
    isolated(
        "a_directly_installed_host_that_stopped_incomplete_is_not_replaced",
        || {
            let (dir, next_dir) = (TestDir::new(), TestDir::new());
            let host = common::start(common::config(&dir));
            host.capture_feed_samples();
            mev_host::install(&host);
            let runner = attach_global(&host, &dir.socket());
            let mut holder = host.publisher();
            let tap = holder.tap().unwrap();
            host.shutdown();
            assert!(final_datapoint(&host).0, "incomplete");

            assert!(matches!(
                prepare(&next_dir.socket()),
                Err(MevError::AlreadyInstalled)
            ));
            assert!(is_installed(&host));
            drop(tap);
            mev_host::uninstall();
            drop(runner);
        },
    );
}

/// A `mevSession` stuck past the shutdown deadline keeps its listener. A new
/// service on that path is refused at once, by name, and leaves the socket as
/// it is; once the old thread is gone, the same service starts.
#[test]
fn a_socket_still_in_use_is_refused_by_name_until_it_is_free() {
    isolated(
        "a_socket_still_in_use_is_refused_by_name_until_it_is_free",
        || {
            let stuck = StuckWelcome::new(false, false, Arc::new(AtomicBool::new(false)));
            let host = Arc::clone(&stuck.host);
            let socket = stuck.dir.socket();
            drop(stuck.service);
            let reported = final_datapoint(&host);
            assert!(reported.0, "{reported:?}");
            assert_eq!(reported.1, 0, "no pins: {reported:?}");
            assert!(reported.2 >= 1, "a detached thread: {reported:?}");
            assert!(stuck.task.exists(), "still stuck");
            let inode = || {
                let metadata = std::fs::symlink_metadata(&socket).unwrap();
                (metadata.dev(), metadata.ino())
            };
            let listening = inode();
            let refused = |service: &MevService| {
                let started = Instant::now();
                let outcome = service.start_accepting();
                let took = started.elapsed();
                assert!(took < Duration::from_secs(1), "{took:?}");
                let Err(error) = outcome else {
                    panic!("started on a socket in use");
                };
                let message = error.to_string();
                assert!(
                    message.contains(socket.to_str().unwrap()) && message.contains("in use"),
                    "{message}"
                );
                assert_eq!(inode(), listening);
            };

            let first = prepare(&socket).unwrap();
            refused(&first);
            drop(first);
            let next = prepare(&socket).unwrap();
            refused(&next);

            stuck.release.send(()).unwrap();
            wait_until("mevSession to exit", || !stuck.task.exists());
            next.start_accepting().unwrap();
            let runner = attach_global(next.host(), &socket);
            assert!(next.host().is_active());
            assert_eq!(next.host().status().generation, runner.generation);
            drop(next);
            drop((stuck.candidate, runner));
        },
    );
}

/// Worker origins are set only while the feature is configured: an
/// unconfigured worker keeps origin 0; one started after `prepare` gets its
/// origin; after the guard is gone, new workers keep 0 again.
#[test]
fn worker_origin_follows_the_configured_gate() {
    isolated("worker_origin_follows_the_configured_gate", || {
        let worker = || {
            thread::spawn(|| {
                thread_start(ORIGIN_BANKING);
                mev_host::origin()
            })
            .join()
            .unwrap()
        };
        assert_eq!(worker(), 0);
        let dir = TestDir::new();
        let service = prepare(&dir.socket()).unwrap();
        assert_eq!(worker(), ORIGIN_BANKING);
        drop(service);
        assert_eq!(worker(), 0);
    });
}

// ---- design 30: MEV and BAM exclude each other ----

const BAM_NODE: &str = "http://bam.example:50055";
const BAM_REGISTRY: &str = "https://registry.example/v1/nodes";

fn bam_url_value(url: &str) -> crate::bam_discovery::BamUrl {
    crate::bam_discovery::BamUrl {
        url: url.to_owned(),
        direct: false,
    }
}

fn bam_url(url: Option<&str>) -> Arc<ArcSwap<Option<crate::bam_discovery::BamUrl>>> {
    Arc::new(ArcSwap::from_pointee(url.map(bam_url_value)))
}

/// A service whose validator has a BAM URL, a node's or a registry's, is
/// refused before anything is created or installed, naming the option
/// given; an inject configuration is named as such.
#[test]
fn a_bam_url_refuses_the_service() {
    isolated("a_bam_url_refuses_the_service", || {
        let dir = TestDir::new();
        for url in [BAM_NODE, BAM_REGISTRY] {
            for inject in [false, true] {
                let config = MevConfig {
                    inject,
                    ..config(&dir.socket())
                };
                let refused = prepare_with_bam_url(&config, bam_url(Some(url))).err();
                assert_eq!(refused, Some(MevError::WithBam { inject }), "{url}");
                assert!(!mev_host::configured());
                assert!(mev_host::global_host().is_none());
                assert!(!dir.socket().exists());
            }
        }
        // A control: the same configuration without a URL.
        let service = prepare_with_bam_url(&config(&dir.socket()), bam_url(None)).unwrap();
        assert!(installed(&service));
        assert!(crate::mev::admin_status().bam_excluded);
    });
}

/// The real service and real runners over the control socket, with the
/// validator's live BAM URL. While it is set, `start_accepting` opens
/// nothing, and once accepting a ready runner is told `Administrative`
/// and nothing attaches. Once it is cleared the next runner (after the
/// back-off the refused one was charged) attaches. While the service is
/// installed, any BAM URL of this process is refused (`store_bam_url`) and
/// a clear accepted; after a clean shutdown a URL is stored again.
#[test]
fn a_runner_attaches_only_while_the_bam_url_is_empty() {
    isolated("a_runner_attaches_only_while_the_bam_url_is_empty", || {
        let dir = TestDir::new();
        let live = bam_url(None);
        let service = prepare_with_bam_url(&config(&dir.socket()), Arc::clone(&live)).unwrap();
        let host = Arc::clone(service.host());
        let capability = host.service_window_capability();
        assert_eq!(capability.windows, capability.lock_free);

        // The validator's own URL, as nothing but a direct write can set it
        // now: `store_bam_url` refuses it.
        assert!(!crate::mev::store_bam_url(
            &live,
            Some(bam_url_value(BAM_NODE))
        ));
        assert_eq!(*live.load_full(), None);
        live.store(Arc::new(Some(bam_url_value(BAM_NODE))));
        assert_eq!(service.start_accepting(), Err(MevError::BamUrlSet));
        assert!(!dir.socket().exists(), "nothing opened");
        assert!(crate::mev::store_bam_url(&live, None), "a clear");
        service.start_accepting().unwrap();

        live.store(Arc::new(Some(bam_url_value(BAM_REGISTRY))));
        let mut refused = greet(&dir.socket()).runner();
        refused.control.announce_ready();
        assert_eq!(refused.detach_reason(), Some(DetachReason::Administrative));
        let status = crate::mev::admin_status();
        assert!(status.configured && status.accepting && status.bam_excluded);
        assert!(!status.attached && status.generation == 0);
        assert!(!mev_host::enabled());

        // Another slot of this process: refused too while installed.
        let other = bam_url(None);
        assert!(!crate::mev::store_bam_url(
            &other,
            Some(bam_url_value(BAM_NODE))
        ));
        assert_eq!(*other.load_full(), None);

        live.store(Arc::new(None));
        let mut welcomed = None;
        wait_until("a Welcome after the back-off", || {
            match greet(&dir.socket()) {
                Greeting::Welcome(runner) => {
                    welcomed = Some(*runner);
                    true
                }
                Greeting::Reject(_) | Greeting::Closed => {
                    thread::sleep(Duration::from_millis(100));
                    false
                }
            }
        });
        let runner = welcomed.unwrap();
        runner.control.announce_ready();
        wait_until("the session to be promoted", || {
            let status = host.status();
            status.attached && status.generation == runner.generation && mev_host::enabled()
        });
        assert!(crate::mev::admin_status().attached);

        drop((runner, refused, host));
        drop(service);
        assert!(!mev_host::configured(), "cleanly uninstalled");
        assert!(crate::mev::store_bam_url(
            &other,
            Some(bam_url_value(BAM_NODE))
        ));
        assert_eq!(*other.load_full(), Some(bam_url_value(BAM_NODE)));
    });
}
