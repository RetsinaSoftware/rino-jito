//! The feed memory policy (design 29.1) through the host's normal entry
//! points: `Host::new` creates V, the session thread creates the R of each
//! generation a real runner attaches over the real socket, `status()`
//! reports the outcome `mevStatus` carries, and the first failure is logged
//! once.
//!
//! Refusals are real refusals by the kernel: each such case runs in a
//! process of its own (this test binary, re-executed) under a seccomp filter
//! that fails `get_mempolicy`, so they do not depend on what this host
//! allows, and that ends the process if `mbind` were called. The filter is
//! installed on the test's thread and inherited by every thread created
//! after it, so one installed after `Host::new` and before the service
//! starts refuses the policy on R only. A thread policy set the same way
//! is inherited by the session thread too (design 29.2). The same filter
//! matches the upgrade of a feed mapping to its protection (`mprotect` of
//! exactly V's or R's length to exactly its protection): it refuses it after
//! a real bind, or ends the process where nothing may be bound (design 29.2
//! item 4). Under `MEV_STRICT_FEED_NUMA_POLICY` a filter that cannot be
//! installed fails the case.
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
    common::*,
    mev_api::{
        layout::Layout,
        shm::{NumaPolicy, PolicyCall, ProtectCall, ValidatorRegion, filter_feed_calls},
    },
    mev_host::Host,
    nix::libc,
    std::{
        process::Command,
        sync::{Arc, Mutex, PoisonError},
    },
};

/// Set to a case of the re-executed test.
const CHILD_ENV: &str = "MEV_HOST_FEED_NUMA_POLICY_CHILD";
/// Set (to anything) for the strict run on a host that allows the policy.
const STRICT_ENV: &str = "MEV_STRICT_FEED_NUMA_POLICY";
/// The target the policy's warning is logged under, as every operator line of
/// the host is.
const TARGET: &str = "solana_mev_host";
/// How the policy's warning begins. Others, such as a refused `mlock` of R
/// under a low memlock limit, are not this test's.
const POLICY_WARNING: &str = "mev host: feed memory policy ";

/// The policy's warnings ([`TARGET`], [`POLICY_WARNING`]), in a child
/// process.
struct Warnings(Mutex<Vec<String>>);

static WARNINGS: Warnings = Warnings(Mutex::new(Vec::new()));

impl log::Log for Warnings {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Warn && metadata.target() == TARGET
    }

    fn log(&self, record: &log::Record<'_>) {
        let line = record.args().to_string();
        if self.enabled(record.metadata()) && line.starts_with(POLICY_WARNING) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line);
        }
    }

    fn flush(&self) {}
}

fn warnings() -> Vec<String> {
    WARNINGS
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Attaches a runner, lets it go, and attaches the next generation: two R
/// created by the session thread. Returns the policy reported while each
/// was attached.
fn two_generations(host: &Arc<Host>, dir: &TestDir) -> [NumaPolicy; 2] {
    two_generations_with(host, dir, || {})
}

/// [`two_generations`], with `attached` called while each is attached.
fn two_generations_with(
    host: &Arc<Host>,
    dir: &TestDir,
    mut attached: impl FnMut(),
) -> [NumaPolicy; 2] {
    let mut first = attach(host, &dir.socket());
    let at_first = host.status().feed_numa_policy;
    attached();
    first.goodbye();
    wait_until("goodbye", || !host.status().attached);
    let second = attach(host, &dir.socket());
    assert_eq!(second.generation, first.generation + 1);
    let at_second = host.status().feed_numa_policy;
    attached();
    drop(second);
    wait_until("disconnect", || !host.status().attached);
    [at_first, at_second]
}

/// Default on, nothing injected: two generations are served, and the
/// status is `Applied` or this host's own first refusal, kept from then on.
#[test]
fn the_host_sets_the_numa_policy_by_default() {
    let dir = TestDir::new();
    let config = config(&dir);
    assert!(config.feed_numa_policy);
    let host = start(config);
    let at_start = host.status().feed_numa_policy;
    let [at_first, at_second] = two_generations(&host, &dir);
    let last = host.status().feed_numa_policy;
    for policy in [at_start, at_first, at_second, last] {
        assert_ne!(policy, NumaPolicy::Off);
    }
    // A failure, once there, stays.
    if at_start.failed() {
        assert_eq!([at_first, at_second, last], [at_start; 3]);
    } else if at_first.failed() {
        assert_eq!([at_second, last], [at_first; 2]);
    }
    if std::env::var_os(STRICT_ENV).is_some() {
        assert_eq!(last, NumaPolicy::Applied);
    } else if last.failed() {
        eprintln!("UNSUPPORTED on this host: feed memory policy {last:?}");
    }
    host.shutdown();
}

/// Runs the test `name` again, alone, in a new process with [`CHILD_ENV`]
/// set to `case`, and requires that it passed.
fn child(name: &str, case: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, case)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{case}: {:?}\n{stdout}\n{stderr}",
        output.status
    );
    eprint!("{stderr}");
}

/// The upgrade of the validator's mapping of V (`v`) or R (`r`) to its
/// protection, as the feed makes it only after a bind, treated as `action`.
fn upgrade(region: char, action: PolicyCall) -> ProtectCall {
    let layout = Layout::new(&layout()).unwrap();
    match region {
        'v' => ProtectCall {
            len: layout.v_bytes(),
            prot: libc::PROT_READ | libc::PROT_WRITE,
            action,
        },
        'r' => ProtectCall {
            len: layout.r_bytes(),
            prot: libc::PROT_READ,
            action,
        },
        other => panic!("no region {other}"),
    }
}

/// Neither V nor R may be upgraded: they are to be mapped directly.
fn no_upgrade() -> [ProtectCall; 2] {
    [
        upgrade('v', PolicyCall::Kill),
        upgrade('r', PolicyCall::Kill),
    ]
}

/// Installs the filter of a case; `false` (after saying so) where this host
/// refuses seccomp filters. Fails instead in strict mode.
fn filter_or_skip(get_mempolicy: PolicyCall, mbind: PolicyCall, protect: &[ProtectCall]) -> bool {
    match filter_feed_calls(get_mempolicy, mbind, protect) {
        Ok(()) => true,
        Err(errno) => {
            unsupported::<()>(&format!("seccomp filter (errno {errno})"));
            false
        }
    }
}

/// The policies of the validator's own mappings of the feed in this
/// process, (V, R), from `/proc/self/maps` and `/proc/self/numa_maps`: V
/// read-write and R read-only (the runner's are the other way round).
fn validator_policies() -> (Vec<String>, Vec<String>) {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let numa = std::fs::read_to_string("/proc/self/numa_maps").unwrap();
    let policy = |start: &str| {
        let line = numa
            .lines()
            .find(|line| line.split_whitespace().next() == Some(start))
            .unwrap_or_else(|| panic!("no numa_maps line at {start}"));
        line.split_whitespace().nth(1).unwrap().to_owned()
    };
    let (mut v, mut r) = (Vec::new(), Vec::new());
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let start = fields.next().unwrap().split_once('-').unwrap().0;
        let perms = fields.next().unwrap();
        if line.contains("/memfd:mev-v") && perms == "rw-s" {
            v.push(policy(start));
        } else if line.contains("/memfd:mev-r") && perms == "r--s" {
            r.push(policy(start));
        }
    }
    (v, r)
}

/// Requires every mapping of the validator to have its protection and the
/// policy column `v` (V) and `r` (R): `bind:` the allowed nodes where it is
/// bound, `default` where it was made directly by a thread under the default
/// policy, never on the file of a refused attempt.
fn check_validator_mappings(v: &str, r: &str) {
    let (have_v, have_r) = validator_policies();
    eprintln!("validator mappings: V {have_v:?}, R {have_r:?}");
    assert!(
        !have_v.is_empty() && !have_r.is_empty(),
        "V {have_v:?}, R {have_r:?}"
    );
    assert!(
        have_v.iter().all(|policy| policy == v),
        "V {have_v:?}, expected {v}"
    );
    assert!(
        have_r.iter().all(|policy| policy == r),
        "R {have_r:?}, expected {r}"
    );
}

/// `bind:` the nodes this process may use, as `numa_maps` shows a bound
/// mapping.
fn bound() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let nodes = status
        .lines()
        .find_map(|line| line.strip_prefix("Mems_allowed_list:"))
        .unwrap()
        .trim();
    format!("bind:{nodes}")
}

/// Whether a region created by this thread is bound here; says so and
/// returns `false` otherwise (fails in strict mode).
fn binds_here() -> bool {
    if std::fs::read_to_string("/proc/self/numa_maps").is_err() {
        return unsupported::<()>("/proc/self/numa_maps").is_some();
    }
    let probe = ValidatorRegion::create_with_numa_policy(&layout(), &limits(), true).unwrap();
    let v = probe.numa_policy().v;
    drop(probe);
    if v != NumaPolicy::Applied {
        return unsupported::<()>(&format!("feed memory policy {v:?}")).is_some();
    }
    true
}

/// Refused on V and every R, refused on R only, and turned off (no call
/// made at all, or the process ends), V and every R mapped directly
/// (their upgrade would end the process); and, where this host binds, the
/// upgrade after a bind refused on V only or on R only (design 29.2 item
/// 4): every runner is admitted and served, the status reports the first
/// failure from then on (or `Off`), exactly one warning names it (none when
/// off), and a region whose upgrade was refused is made directly, unbound,
/// with its protection, while the other is bound.
#[test]
fn refused_and_disabled_policies_leave_the_service_running() {
    let Ok(case) = std::env::var(CHILD_ENV) else {
        for case in ["v", "r", "off", "v-upgrade", "r-upgrade"] {
            child(
                "refused_and_disabled_policies_leave_the_service_running",
                case,
            );
        }
        return;
    };
    log::set_logger(&WARNINGS).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    let dir = TestDir::new();
    let mut config = config(&dir);
    let (expected, named) = match case.as_str() {
        "v" => {
            if !filter_or_skip(
                PolicyCall::Fail(libc::EPERM),
                PolicyCall::Kill,
                &no_upgrade(),
            ) {
                return;
            }
            let host = start(config);
            let refused = NumaPolicy::Refused { errno: libc::EPERM };
            assert_eq!(host.status().feed_numa_policy, refused);
            assert_eq!(two_generations(&host, &dir), [refused, refused]);
            host.shutdown();
            (refused, "V")
        }
        "v-upgrade" => {
            if !binds_here() {
                return;
            }
            let refuse = [upgrade('v', PolicyCall::Fail(libc::EACCES))];
            if !filter_or_skip(PolicyCall::Allow, PolicyCall::Allow, &refuse) {
                return;
            }
            let host = start(config);
            let refused = NumaPolicy::Refused {
                errno: libc::EACCES,
            };
            assert_eq!(host.status().feed_numa_policy, refused);
            let bound = bound();
            let generations = two_generations_with(&host, &dir, || {
                check_validator_mappings("default", &bound);
            });
            assert_eq!(generations, [refused, refused]);
            host.shutdown();
            (refused, "V")
        }
        "r-upgrade" => {
            if !binds_here() {
                return;
            }
            let host = Host::new(config).unwrap();
            assert_eq!(host.status().feed_numa_policy, NumaPolicy::Applied);
            let refuse = [upgrade('r', PolicyCall::Fail(libc::EACCES))];
            if !filter_or_skip(PolicyCall::Allow, PolicyCall::Allow, &refuse) {
                return;
            }
            host.start_service().unwrap();
            host.start_accepting().unwrap();
            let refused = NumaPolicy::Refused {
                errno: libc::EACCES,
            };
            let bound = bound();
            let generations = two_generations_with(&host, &dir, || {
                check_validator_mappings(&bound, "default");
            });
            assert_eq!(generations, [refused, refused]);
            host.shutdown();
            (refused, "R of generation 1")
        }
        "r" => {
            // V as this host has it; the session thread, started after the
            // filter, is refused on every R.
            let host = Host::new(config).unwrap();
            let v = host.status().feed_numa_policy;
            let no_r_upgrade = [upgrade('r', PolicyCall::Kill)];
            if !filter_or_skip(
                PolicyCall::Fail(libc::EACCES),
                PolicyCall::Kill,
                &no_r_upgrade,
            ) {
                return;
            }
            host.start_service().unwrap();
            host.start_accepting().unwrap();
            // Where this host itself refused V, that failure is the one
            // kept and logged.
            let (expected, named) = if v.failed() {
                (v, "V")
            } else {
                // Inherited where the test itself runs under a policy.
                assert!(matches!(v, NumaPolicy::Applied | NumaPolicy::Inherited));
                let refused = NumaPolicy::Refused {
                    errno: libc::EACCES,
                };
                (refused, "R of generation 1")
            };
            assert_eq!(two_generations(&host, &dir), [expected, expected]);
            host.shutdown();
            (expected, named)
        }
        "off" => {
            if !filter_or_skip(PolicyCall::Kill, PolicyCall::Kill, &no_upgrade()) {
                return;
            }
            config.feed_numa_policy = false;
            let host = start(config);
            assert_eq!(host.status().feed_numa_policy, NumaPolicy::Off);
            assert_eq!(
                two_generations(&host, &dir),
                [NumaPolicy::Off, NumaPolicy::Off]
            );
            host.shutdown();
            assert_eq!(warnings(), Vec::<String>::new());
            return;
        }
        other => panic!("unknown case {other}"),
    };
    let warnings = warnings();
    let errno = expected.errno().unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains(&format!("applied to {named} (errno {errno})")),
        "{warnings:?}"
    );
}

/// Words of the node masks below.
const MASK_WORDS: usize = 16;
/// Their bits, plus one: the kernel uses one bit fewer than it is told.
/// Sized from `c_ulong`, so the kernel never reads or writes past a mask.
const MASK_MAXNODE: libc::c_ulong =
    MASK_WORDS as libc::c_ulong * libc::c_ulong::BITS as libc::c_ulong + 1;
/// `get_mempolicy` flags (`<linux/mempolicy.h>`; `libc` does not define
/// them): the node of the page at the address, and the allowed nodes.
const MPOL_F_NODE: libc::c_ulong = 1;
const MPOL_F_ADDR: libc::c_ulong = 1 << 1;
const MPOL_F_MEMS_ALLOWED: libc::c_ulong = 1 << 2;

/// Says that this host lacks `what` for the fixture and returns `None`;
/// fails instead in strict mode.
fn unsupported<T>(what: &str) -> Option<T> {
    assert!(std::env::var_os(STRICT_ENV).is_none(), "strict: {what}");
    eprintln!("UNSUPPORTED on this host: {what}");
    None
}

/// Fixture: binds the calling thread's own policy (`MPOL_BIND`) to one
/// allowed node other than the one its pages are placed on by first touch,
/// so that placement shows which policy the feed followed. Returns that
/// node. Where this host lacks `numa_maps`, a second allowed node, or
/// refuses a policy call, says so and returns `None` (fails in strict mode).
fn bind_thread_to_another_node() -> Option<usize> {
    if std::fs::read_to_string("/proc/self/numa_maps").is_err() {
        return unsupported("/proc/self/numa_maps");
    }
    let mut allowed: [libc::c_ulong; MASK_WORDS] = [0; MASK_WORDS];
    // A page of this thread's stack, placed by first touch.
    let touched = std::hint::black_box(0u64);
    let mut node: libc::c_int = -1;
    let no_maxnode: libc::c_ulong = 0;
    // SAFETY: `allowed` is writable for `MASK_MAXNODE - 1` bits and `node`
    // for one int; `touched` is a live, touched address of this thread.
    let (queried, located) = unsafe {
        (
            libc::syscall(
                libc::SYS_get_mempolicy,
                std::ptr::null_mut::<libc::c_int>(),
                allowed.as_mut_ptr(),
                MASK_MAXNODE,
                std::ptr::null_mut::<libc::c_void>(),
                MPOL_F_MEMS_ALLOWED,
            ),
            libc::syscall(
                libc::SYS_get_mempolicy,
                &raw mut node,
                std::ptr::null_mut::<libc::c_ulong>(),
                no_maxnode,
                (&raw const touched).cast::<libc::c_void>(),
                MPOL_F_NODE | MPOL_F_ADDR,
            ),
        )
    };
    if queried != 0 || located != 0 {
        let errno = std::io::Error::last_os_error();
        return unsupported(&format!("get_mempolicy refused ({errno})"));
    }
    let bits = libc::c_ulong::BITS as usize;
    let target = (0..MASK_WORDS * bits)
        .filter(|n| allowed[n / bits] & (1 << (n % bits)) != 0)
        .find(|n| i64::try_from(*n).ok() != Some(i64::from(node)));
    let Some(target) = target else {
        return unsupported(&format!("one allowed memory node {allowed:x?}"));
    };
    let mut mask: [libc::c_ulong; MASK_WORDS] = [0; MASK_WORDS];
    mask[target / bits] = 1 << (target % bits);
    // SAFETY: the kernel only reads `mask`, within `MASK_MAXNODE - 1` bits.
    let bound = unsafe {
        libc::syscall(
            libc::SYS_set_mempolicy,
            libc::c_long::from(libc::MPOL_BIND),
            mask.as_ptr(),
            MASK_MAXNODE,
        )
    };
    if bound != 0 {
        let errno = std::io::Error::last_os_error();
        return unsupported(&format!("set_mempolicy refused ({errno})"));
    }
    eprintln!("first touch on node {node}; thread bound to node {target}");
    Some(target)
}

/// Pages of the feed's mappings in this process (the validator's and the
/// runner's of V and R) on each node, from `/proc/self/numa_maps`: (V, R)
/// on `node`; panics on a page elsewhere. Its availability was checked by
/// the fixture, so any failure here is the product's.
fn feed_pages_on(node: usize) -> (u64, u64) {
    let maps = std::fs::read_to_string("/proc/self/numa_maps").unwrap();
    let (mut v, mut r) = (0, 0);
    for line in maps.lines() {
        let count = if line.contains("/memfd:mev-v") {
            &mut v
        } else if line.contains("/memfd:mev-r") {
            &mut r
        } else {
            continue;
        };
        for (at, pages) in line
            .split_whitespace()
            .filter_map(|field| field.strip_prefix('N')?.split_once('='))
        {
            assert_eq!(at.parse::<usize>().unwrap(), node, "{line}");
            *count += pages.parse::<u64>().unwrap();
        }
    }
    (v, r)
}

/// Design 29.2: a validator started under a memory policy of its own (here
/// `MPOL_BIND` to a node other than the one it runs on) keeps it, with the
/// feed policy on as with it off: the status says `Inherited` (or `Off`),
/// nothing is bound (`mbind` would end the process), nothing is logged, and
/// V and the R of two generations, each attached by a runner, have every
/// page on that node.
#[test]
fn an_inherited_policy_is_kept_on_v_and_every_r() {
    let Ok(case) = std::env::var(CHILD_ENV) else {
        for case in ["on", "off"] {
            child("an_inherited_policy_is_kept_on_v_and_every_r", case);
        }
        return;
    };
    log::set_logger(&WARNINGS).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    let Some(node) = bind_thread_to_another_node() else {
        return;
    };
    let dir = TestDir::new();
    let mut config = config(&dir);
    let (expected, get_mempolicy) = match case.as_str() {
        "on" => (NumaPolicy::Inherited, PolicyCall::Allow),
        "off" => (NumaPolicy::Off, PolicyCall::Kill),
        other => panic!("unknown case {other}"),
    };
    config.feed_numa_policy = case == "on";
    // Mapped directly: an upgrade would end the process (design 29.2 item
    // 4). A filter that cannot be installed fails in strict mode.
    if !filter_or_skip(get_mempolicy, PolicyCall::Kill, &no_upgrade()) {
        return;
    }
    let host = start(config);
    assert_eq!(host.status().feed_numa_policy, expected);
    let mut generation = 0;
    for _ in 0..2 {
        let mut runner = attach(&host, &dir.socket());
        assert!(runner.generation > generation);
        generation = runner.generation;
        let (v, r) = feed_pages_on(node);
        eprintln!("{case}: generation {generation}: V {v} and R {r} pages on node {node}");
        assert!(v > 0 && r > 0, "V {v}, R {r}");
        assert_eq!(host.status().feed_numa_policy, expected);
        runner.goodbye();
        wait_until("goodbye", || !host.status().attached);
    }
    host.shutdown();
    assert_eq!(warnings(), Vec::<String>::new());
}
