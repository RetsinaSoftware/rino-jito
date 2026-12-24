//! The feed memory policy (design 29.1) on the validator's own mappings,
//! found by address in `/proc/self/numa_maps`, and the low-level handling of
//! a refused or missing query, a refused bind and a refused protection after
//! a bind. Refusals by a running host (V, R only, off) are covered through
//! the host in `mev-host/tests/feed_numa_policy.rs`, as is an inherited
//! thread policy (design 29.2). The order of design 29.2 (nothing resident
//! before the bind, under `mlockall(MCL_FUTURE)`), that only a mapping to be
//! bound is made inaccessible (item 4), and that the seals hold on that path
//! are covered here.
//!
//! Where this host lacks `numa_maps` or `Mems_allowed_list`, or refuses the
//! policy or a seccomp filter, the observation is skipped and said so. With
//! `MEV_STRICT_FEED_NUMA_POLICY` set, those files, an applied policy, a
//! bind to exactly the allowed nodes and the filter are required, and one
//! line per mapping records what was seen.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::*;

const STRICT_ENV: &str = "MEV_STRICT_FEED_NUMA_POLICY";
/// Set to a case of the re-executed test.
const CHILD_ENV: &str = "MEV_API_FEED_NUMA_POLICY_CHILD";

fn strict() -> bool {
    std::env::var_os(STRICT_ENV).is_some()
}

fn config() -> LayoutConfig {
    LayoutConfig {
        feed_ring_count: 4,
        feed_ring_bytes: 65_536,
        inject_ring_bytes: 32_768,
        query_ring_bytes: 65_536,
    }
}

fn limits() -> Limits {
    Limits {
        max_record_bytes: 4096,
        ..Limits::default()
    }
}

/// The runner's attach of `session`: the regions stay usable.
fn attach(region: &ValidatorRegion, session: &SessionRegion) {
    RunnerRegions::attach(
        region.fd().try_clone_to_owned().unwrap(),
        session.fd().try_clone_to_owned().unwrap(),
        &region.layout().welcome(),
        region.limits(),
        session.generation(),
    )
    .unwrap();
}

/// The line of `/proc/self/numa_maps` of the mapping that starts at `map`,
/// or `None` where the file cannot be read (required in strict mode).
fn numa_maps_line(map: &Mapping) -> Option<String> {
    let maps = match std::fs::read_to_string("/proc/self/numa_maps") {
        Ok(maps) => maps,
        Err(error) => {
            assert!(!strict(), "strict: /proc/self/numa_maps: {error}");
            return None;
        }
    };
    let base = map.base.as_ptr().addr();
    let line = maps.lines().find(|line| {
        line.split_whitespace()
            .next()
            .and_then(|start| usize::from_str_radix(start, 16).ok())
            == Some(base)
    });
    Some(
        line.unwrap_or_else(|| panic!("no numa_maps line at {base:x}"))
            .to_owned(),
    )
}

/// The policy column of a `numa_maps` line (`bind:0-1`, `default`, ...).
fn policy_of(line: &str) -> &str {
    line.split_whitespace().nth(1).unwrap()
}

/// `Mems_allowed_list` of this process, in the format `numa_maps` uses, or
/// `None` without it (required in strict mode).
fn mems_allowed_list() -> Option<String> {
    let list = std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("Mems_allowed_list:"))
        .map(|list| list.trim().to_owned());
    assert!(!strict() || list.is_some(), "strict: no Mems_allowed_list");
    list
}

/// A fresh shared mapping created by the calling thread without the
/// policy: its `numa_maps` policy is what an unbound region of this thread
/// shows, whatever policy the thread inherited.
fn unbound_control() -> (OwnedFd, Arc<Mapping>) {
    let fd = memfd(c"mev-control", libc::MFD_CLOEXEC).unwrap();
    set_len(fd.as_fd(), 4096).unwrap();
    let map = Mapping::new(fd.as_fd(), 4096, false).unwrap();
    (fd, map)
}

/// The calling thread's own policy, where the kernel tells it.
fn thread_policy() -> Option<(libc::c_int, Vec<libc::c_ulong>)> {
    let mut mode: libc::c_int = 0;
    let mut nodes: Vec<libc::c_ulong> = vec![0; NODE_MASK_WORDS];
    let no_flags: libc::c_ulong = 0;
    // SAFETY: as in `Mapping::bind_allowed`, with the mode written too.
    let result = unsafe {
        libc::syscall(
            libc::SYS_get_mempolicy,
            &raw mut mode,
            nodes.as_mut_ptr(),
            NODE_MASK_MAXNODE,
            core::ptr::null_mut::<libc::c_void>(),
            no_flags,
        )
    };
    (result == 0).then_some((mode, nodes))
}

/// Checks one mapping of the validator against its reported outcome:
/// bound to exactly the allowed nodes when applied, as unbound as the
/// control otherwise. Prints what was seen.
fn check(name: &str, map: &Mapping, outcome: NumaPolicy, huge: bool, unbound: &Option<String>) {
    let allowed = mems_allowed_list();
    let expected = match outcome {
        NumaPolicy::Applied => allowed.as_ref().map(|nodes| format!("bind:{nodes}")),
        NumaPolicy::Off
        | NumaPolicy::Inherited
        | NumaPolicy::Refused { .. }
        | NumaPolicy::Unsupported => unbound.clone(),
    };
    let Some(line) = numa_maps_line(map) else {
        eprintln!("UNSUPPORTED on this host: /proc/self/numa_maps ({name}: {outcome:?})");
        return;
    };
    let policy = policy_of(&line);
    eprintln!(
        "feed numa policy: {name} at {:x}: {outcome:?}, numa_maps {policy}, expected {}, allowed \
         {}",
        map.base.as_ptr().addr(),
        expected.as_deref().unwrap_or("?"),
        allowed.as_deref().unwrap_or("?"),
    );
    // The line is this region's own: a huge-page V shows `huge`.
    assert_eq!(
        line.split_whitespace().any(|field| field == "huge"),
        huge,
        "{line}"
    );
    if strict() {
        assert_eq!(outcome, NumaPolicy::Applied, "strict: {name}");
    }
    match (&expected, outcome) {
        (Some(expected), _) => assert_eq!(policy, expected, "{name}: {line}"),
        (None, NumaPolicy::Applied) => assert!(policy.starts_with("bind:"), "{name}: {line}"),
        (None, _) => {}
    }
}

/// Design 29.1 on the validator's own mappings, found by address: the V
/// that was kept (huge pages where available), a V on regular pages as the
/// fallback builds it, and the R of two generations, both held. Each is
/// bound to exactly the allowed nodes, or, where this host refuses, works
/// all the same, shows what an unbound mapping of this thread shows, and
/// the first refusal is kept. The thread's own policy is not changed.
#[test]
fn the_numa_policy_binds_the_kept_v_the_fallback_v_and_two_generations_of_r() {
    thread::spawn(|| {
        let before = thread_policy();
        let (control_fd, control) = unbound_control();
        let unbound = numa_maps_line(&control).map(|line| policy_of(&line).to_owned());
        let region = ValidatorRegion::create_with_numa_policy(&config(), &limits(), true).unwrap();
        let first = region.new_session(1).unwrap();
        let second = region.new_session(2).unwrap();
        let report = region.numa_policy();
        let huge = region.report().page_kind == PageKind::Huge2M;
        check("V", &region.map, report.v, huge, &unbound);
        check("R 1", &first.map, first.numa_policy, false, &unbound);
        check("R 2", &second.map, second.numa_policy, false, &unbound);
        let outcomes = [
            (PolicyRegion::V, report.v),
            (PolicyRegion::R { generation: 1 }, first.numa_policy),
            (PolicyRegion::R { generation: 2 }, second.numa_policy),
        ];
        let first_failure = outcomes.into_iter().find(|(_, outcome)| outcome.failed());
        assert_eq!(report.first_failure, first_failure);
        // Inherited where this thread has a policy of its own (design
        // 29.2), on every region alike.
        let inherited = outcomes
            .iter()
            .any(|(_, outcome)| *outcome == NumaPolicy::Inherited);
        assert_eq!(report.inherited, inherited);
        let otherwise = if inherited {
            NumaPolicy::Inherited
        } else {
            NumaPolicy::Applied
        };
        assert_eq!(
            report.outcome(),
            first_failure.map_or(otherwise, |(_, outcome)| outcome)
        );
        attach(&region, &second);

        // The fallback V of `create_with_numa_policy`, built directly.
        let layout = Layout::new(&config()).unwrap();
        let (_fd, fallback, policy) = ValidatorRegion::build(&layout, false, true).unwrap();
        assert_ne!(policy, NumaPolicy::Off);
        check("regular V", &fallback, policy, false, &unbound);

        assert_eq!(thread_policy(), before);
        drop((control_fd, control));
    })
    .join()
    .unwrap();
}

/// Counts, on this thread from now on, the mappings of V and R made
/// inaccessible to be bound.
fn count_boundaries() -> std::rc::Rc<std::cell::Cell<usize>> {
    let count = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let counted = std::rc::Rc::clone(&count);
    reserved::AT_BOUNDARY.set(Some(Box::new(move |_, _| {
        counted.set(counted.get() + 1);
    })));
    count
}

/// Without the policy, through either constructor, nothing is reported,
/// no mapping is made inaccessible (design 29.2 item 4), and V and the R of
/// two generations have their protection and show what an unbound mapping
/// of the same thread shows; the thread's own policy is unchanged.
#[test]
fn without_the_numa_policy_v_and_r_stay_unbound() {
    thread::spawn(|| {
        let before = thread_policy();
        let (control_fd, control) = unbound_control();
        let unbound = numa_maps_line(&control).map(|line| policy_of(&line).to_owned());
        let boundaries = count_boundaries();
        for region in [
            ValidatorRegion::create(&config(), &limits()).unwrap(),
            ValidatorRegion::create_with_numa_policy(&config(), &limits(), false).unwrap(),
        ] {
            let first = region.new_session(1).unwrap();
            let second = region.new_session(2).unwrap();
            assert_eq!(
                region.numa_policy(),
                NumaPolicyReport {
                    v: NumaPolicy::Off,
                    first_failure: None,
                    inherited: false,
                }
            );
            assert_eq!(
                (first.numa_policy, second.numa_policy),
                (NumaPolicy::Off, NumaPolicy::Off)
            );
            let huge = region.report().page_kind == PageKind::Huge2M;
            for (name, map, huge, want) in [
                ("V", &region.map, huge, "rw-s"),
                ("R 1", &first.map, false, "r--s"),
                ("R 2", &second.map, false, "r--s"),
            ] {
                assert_eq!(perms(map.base.as_ptr().addr()), want, "{name}");
                if let (Some(line), Some(unbound)) = (numa_maps_line(map), &unbound) {
                    assert_eq!(policy_of(&line), unbound, "{name}: {line}");
                    assert_eq!(line.split_whitespace().any(|f| f == "huge"), huge, "{line}");
                }
            }
        }
        assert_eq!(boundaries.get(), 0);
        reserved::AT_BOUNDARY.set(None);
        assert_eq!(thread_policy(), before);
        drop((control_fd, control));
    })
    .join()
    .unwrap();
}

/// Runs this test again, alone, in a new process with [`CHILD_ENV`] set to
/// `case`, and requires that it passed. A case's seccomp filter stays in
/// that process.
fn child(name: &str, case: &str) {
    let (_, module) = module_path!().split_once("::").unwrap();
    let test = format!("{module}::{name}");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test.as_str(), "--exact", "--nocapture", "--test-threads=1"])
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

/// Real refusals by the kernel, each in a process of its own under a
/// seccomp filter, injected where they do not depend on what this host
/// allows: a refused query (`EPERM`) and a kernel without the calls
/// (`ENOSYS`), both with `mbind` and the upgrade of a feed mapping
/// (`mprotect` of V or R to its protection) set to end the process if they
/// were called; and, only where a real query and bind work here, a refused
/// `mbind` (the upgrades again ending the process), and a refused upgrade
/// after a bind: of V with `EACCES` and of R with `ENOSYS`, which is a
/// refusal, not a kernel without the memory policy calls (design 29.2 item
/// 4). Creation never fails, the regions work, V's failure is the one kept,
/// and every mapping ends up made directly, with its protection, as unbound
/// as a mapping made without the policy: never on the file of a refused
/// attempt.
#[test]
fn a_refused_or_missing_policy_call_fails_nothing() {
    const NAME: &str = "a_refused_or_missing_policy_call_fails_nothing";
    let Ok(case) = std::env::var(CHILD_ENV) else {
        for case in ["query", "enosys", "bind", "protect"] {
            child(NAME, case);
        }
        return;
    };
    let layout = Layout::new(&config()).unwrap();
    let v_upgrade = |action| ProtectCall {
        len: layout.v_bytes(),
        prot: libc::PROT_READ | libc::PROT_WRITE,
        action,
    };
    let r_upgrade = |action| ProtectCall {
        len: layout.r_bytes(),
        prot: libc::PROT_READ,
        action,
    };
    let unbound = {
        let (_fd, control) = unbound_control();
        numa_maps_line(&control).map(|line| policy_of(&line).to_owned())
    };
    let refused = |errno| NumaPolicy::Refused { errno };
    let never = [v_upgrade(PolicyCall::Kill), r_upgrade(PolicyCall::Kill)];
    // The filter, and the outcomes on V and on each R.
    let (get_mempolicy, mbind, protect, v, r) = match case.as_str() {
        "query" => (
            PolicyCall::Fail(libc::EPERM),
            PolicyCall::Kill,
            never,
            refused(libc::EPERM),
            refused(libc::EPERM),
        ),
        "enosys" => (
            PolicyCall::Fail(libc::ENOSYS),
            PolicyCall::Kill,
            never,
            NumaPolicy::Unsupported,
            NumaPolicy::Unsupported,
        ),
        "bind" | "protect" => {
            let (_fd, control) = unbound_control();
            let baseline = control.bind_allowed();
            // An inherited policy binds nothing (design 29.2).
            let own = thread_policy().map(|(mode, _)| mode);
            if baseline != NumaPolicy::Applied || own != Some(libc::MPOL_DEFAULT) {
                assert!(!strict(), "strict: {baseline:?}, thread policy {own:?}");
                eprintln!(
                    "UNSUPPORTED on this host: feed memory policy {baseline:?}, thread policy \
                     {own:?}"
                );
                return;
            }
            if case == "bind" {
                (
                    PolicyCall::Allow,
                    PolicyCall::Fail(libc::EACCES),
                    never,
                    refused(libc::EACCES),
                    refused(libc::EACCES),
                )
            } else {
                (
                    PolicyCall::Allow,
                    PolicyCall::Allow,
                    [
                        v_upgrade(PolicyCall::Fail(libc::EACCES)),
                        r_upgrade(PolicyCall::Fail(libc::ENOSYS)),
                    ],
                    refused(libc::EACCES),
                    refused(libc::ENOSYS),
                )
            }
        }
        other => panic!("unknown case {other}"),
    };
    if let Err(errno) = filter_feed_calls(get_mempolicy, mbind, &protect) {
        assert!(!strict(), "strict: seccomp filter (errno {errno})");
        eprintln!("UNSUPPORTED on this host: seccomp filter (errno {errno})");
        return;
    }
    let boundaries = count_boundaries();
    let region = ValidatorRegion::create_with_numa_policy(&config(), &limits(), true).unwrap();
    let first = region.new_session(1).unwrap();
    let second = region.new_session(2).unwrap();
    reserved::AT_BOUNDARY.set(None);
    attach(&region, &first);
    attach(&region, &second);
    assert_eq!((first.numa_policy, second.numa_policy), (r, r));
    assert_eq!(
        region.numa_policy(),
        NumaPolicyReport {
            v,
            first_failure: Some((PolicyRegion::V, v)),
            inherited: false,
        }
    );
    assert_eq!(region.numa_policy().outcome().errno(), v.errno());
    // Inaccessible only to be bound: V (after any huge attempt) and each R
    // where the query worked, none where it did not.
    let boundaries = boundaries.get();
    eprintln!("{case}: {boundaries} mappings made inaccessible to be bound");
    if matches!(case.as_str(), "query" | "enosys") {
        assert_eq!(boundaries, 0);
    } else {
        assert!(boundaries >= 3, "{boundaries}");
    }
    let huge = region.report().page_kind == PageKind::Huge2M;
    for (name, map, huge, want) in [
        ("V", &region.map, huge, "rw-s"),
        ("R 1", &first.map, false, "r--s"),
        ("R 2", &second.map, false, "r--s"),
    ] {
        assert_eq!(perms(map.base.as_ptr().addr()), want, "{name}");
        if let (Some(line), Some(unbound)) = (numa_maps_line(map), &unbound) {
            eprintln!("{case}: {name}: {line}");
            assert_eq!(policy_of(&line), unbound, "{name}: {line}");
            assert_eq!(line.split_whitespace().any(|f| f == "huge"), huge, "{line}");
        }
    }
}

/// What one mapping of V or R was at the boundary before its policy.
#[derive(Debug)]
struct AtBoundary {
    base: usize,
    resident: usize,
    /// Permissions column of `/proc/self/maps`, as `---s`.
    perms: String,
}

/// The kernel's base page size, the unit of `mincore`.
fn page_size() -> usize {
    // SAFETY: no pointer arguments.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).unwrap()
}

/// Base pages of `len` bytes.
fn pages(len: usize) -> usize {
    len.div_ceil(page_size())
}

/// Base pages of `len` bytes at `base` that `mincore` reports resident.
fn resident(base: usize, len: usize) -> usize {
    let mut vector = vec![0u8; pages(len)];
    // SAFETY: `base..base + len` is a live mapping of this process; `vector`
    // has one byte per base page of it.
    let result = unsafe { libc::mincore(base as *mut libc::c_void, len, vector.as_mut_ptr()) };
    assert_eq!(result, 0, "mincore: errno {}", last_errno());
    vector.iter().filter(|page| **page & 1 != 0).count()
}

/// Whether this process may lock what the future-locking test maps:
/// `CAP_IPC_LOCK`, or a `RLIMIT_MEMLOCK` (raised to its hard limit first)
/// with room for `bytes` beyond what is already locked. `Err` names the
/// constraint.
fn lock_budget(bytes: u64) -> Result<(), String> {
    const CAP_IPC_LOCK: u32 = 14;
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    let capable = field("CapEff:")
        .and_then(|caps| u64::from_str_radix(caps, 16).ok())
        .is_some_and(|caps| caps & (1 << CAP_IPC_LOCK) != 0);
    if capable {
        return Ok(());
    }
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is valid for writing and then reading.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) != 0 {
            return Err(format!("getrlimit(RLIMIT_MEMLOCK): errno {}", last_errno()));
        }
        limit.rlim_cur = limit.rlim_max;
        if libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const limit) != 0 {
            return Err(format!("setrlimit(RLIMIT_MEMLOCK): errno {}", last_errno()));
        }
    }
    if limit.rlim_cur == libc::RLIM_INFINITY {
        return Ok(());
    }
    // `VmLck` is in kB.
    let locked = field("VmLck:")
        .and_then(|kb| kb.trim_end_matches("kB").trim().parse::<u64>().ok())
        .unwrap_or(0)
        * 1024;
    let have = limit.rlim_cur.saturating_sub(locked);
    if have < bytes {
        return Err(format!(
            "RLIMIT_MEMLOCK {} bytes ({locked} locked) below the {bytes} this test locks, without \
             CAP_IPC_LOCK",
            limit.rlim_cur
        ));
    }
    Ok(())
}

/// The permissions column of the `/proc/self/maps` line starting at `base`.
fn perms(base: usize) -> String {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let prefix = format!("{base:x}-");
    let line = maps.lines().find(|line| line.starts_with(&prefix)).unwrap();
    line.split_whitespace().nth(1).unwrap().to_owned()
}

/// Design 29.2: in a process of its own under `mlockall(MCL_FUTURE)`, a
/// mapping made with its final protection is populated by `mmap` itself
/// (the control), but V and the R of two generations, created by the
/// validator with the policy on and bound, are inaccessible and have no page
/// resident just before the bind, and are fully resident once created.
/// Where this process may not lock that much (`RLIMIT_MEMLOCK` without
/// `CAP_IPC_LOCK`), the lock is refused, or this host does not bind (then
/// nothing is made inaccessible, design 29.2 item 4), the case is skipped,
/// naming the constraint (required in strict mode).
#[test]
fn feed_mappings_have_no_page_before_their_policy_under_future_locking() {
    const NAME: &str = "feed_mappings_have_no_page_before_their_policy_under_future_locking";
    if std::env::var(CHILD_ENV).is_err() {
        child(NAME, "future");
        return;
    }
    // Everything mapped from here on is locked: V twice (the validator's
    // and the runner's; a 2 MiB multiple, as huge pages need), R of two
    // generations and the runner's second R, the control, and room for the
    // heap and `/proc` reads of the test itself.
    let layout = Layout::new(&config()).unwrap();
    let v = layout.v_bytes().next_multiple_of(2 << 20);
    let control_len = 4 * page_size();
    let budget = 2 * v + 3 * layout.r_bytes() + control_len as u64 + (16 << 20);
    if let Err(constraint) = lock_budget(budget) {
        assert!(!strict(), "strict: {constraint}");
        eprintln!("UNSUPPORTED on this host: {constraint}");
        return;
    }
    // SAFETY: no pointer arguments.
    if unsafe { libc::mlockall(libc::MCL_FUTURE) } != 0 {
        let errno = last_errno();
        assert!(!strict(), "strict: mlockall(MCL_FUTURE): errno {errno}");
        eprintln!("UNSUPPORTED on this host: mlockall(MCL_FUTURE) (errno {errno})");
        return;
    }
    // Control: a shared read-write mapping with its final protection.
    let control_fd = memfd(c"mev-control", libc::MFD_CLOEXEC).unwrap();
    set_len(control_fd.as_fd(), control_len as u64).unwrap();
    let control = Mapping::new(control_fd.as_fd(), control_len as u64, true).unwrap();
    let control_resident = resident(control.base.as_ptr().addr(), control.len);
    eprintln!("future locking: control mapping, {control_resident} of 4 pages resident");
    assert_eq!(
        control_resident, 4,
        "MCL_FUTURE did not populate the control"
    );

    let seen = Arc::new(Mutex::new(Vec::<AtBoundary>::new()));
    let record = Arc::clone(&seen);
    reserved::AT_BOUNDARY.set(Some(Box::new(move |base, len| {
        let at = AtBoundary {
            base,
            resident: resident(base, len),
            perms: perms(base),
        };
        record.lock().unwrap().push(at);
    })));
    let region = ValidatorRegion::create_with_numa_policy(&config(), &limits(), true).unwrap();
    let first = region.new_session(1).unwrap();
    let second = region.new_session(2).unwrap();
    reserved::AT_BOUNDARY.set(None);
    attach(&region, &second);

    let seen = std::mem::take(&mut *seen.lock().unwrap());
    eprintln!("future locking: at the policy boundary {seen:?}");
    for at in &seen {
        assert_eq!(at.resident, 0, "{seen:?}");
        assert_eq!(at.perms, "---s", "{seen:?}");
    }
    // Only a mapping that is bound is made inaccessible first (design 29.2
    // item 4); where this host does not bind, there is nothing to observe.
    let report = region.numa_policy();
    let outcomes = [report.v, first.numa_policy, second.numa_policy];
    if outcomes != [NumaPolicy::Applied; 3] {
        assert!(!strict(), "strict: {outcomes:?}");
        eprintln!("UNSUPPORTED on this host: feed memory policy {outcomes:?}");
        return;
    }
    // The kept V is the last V seen (a huge attempt may precede it), then
    // the two R.
    let [.., v, r1, r2] = seen.as_slice() else {
        panic!("{seen:?}")
    };
    for (at, map) in [(v, &region.map), (r1, &first.map), (r2, &second.map)] {
        assert_eq!(at.base, map.base.as_ptr().addr(), "{seen:?}");
        assert_eq!(at.resident, 0, "{seen:?}");
        assert_eq!(at.perms, "---s", "{seen:?}");
        // Populated afterwards: V write-touched, R allocated and read.
        assert_eq!(resident(at.base, map.len), pages(map.len), "{at:?}");
    }
    assert_eq!(perms(v.base), "rw-s");
    assert_eq!(perms(r1.base), "r--s");
    let huge = region.report().page_kind == PageKind::Huge2M;
    check("V", &region.map, report.v, huge, &None);
    check("R 1", &first.map, first.numa_policy, false, &None);
    check("R 2", &second.map, second.numa_policy, false, &None);
}

/// A reserved mapping that cannot be given its protection is an error of
/// [`Reserved::open`], and is unmapped (the creation then makes the region
/// again directly, on a fresh file): a sealed V refuses to become writable
/// (`F_SEAL_FUTURE_WRITE`), so the path of a bind never bypasses the seals.
#[test]
fn a_refused_protection_is_an_error_and_unmaps() {
    let region = ValidatorRegion::create(&config(), &limits()).unwrap();
    let v_bytes = region.layout().v_bytes();
    let reserved = Reserved::new(region.fd(), v_bytes, true).unwrap();
    let (report, unmapped) = std::sync::mpsc::channel();
    reserved.report_unmap(report);
    assert!(matches!(
        reserved.open(),
        Err(ShmError::Os {
            op: "mprotect",
            errno: libc::EACCES
        })
    ));
    // SAFETY: `gettid` has no preconditions.
    assert_eq!(unmapped.try_recv(), Ok((unsafe { libc::gettid() }, 0)));
    // Read-only, it opens.
    let read_only = Reserved::new(region.fd(), v_bytes, false).unwrap();
    assert_eq!(read_only.open().unwrap().load64(0), Some(MAGIC));
}
