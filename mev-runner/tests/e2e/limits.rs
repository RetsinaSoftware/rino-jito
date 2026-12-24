//! Local layout limits (design 17.7) of the real runner binary, each case in
//! a fresh runner process (the limits are fixed once per process).
//!
//! Three refusals are told apart by what the runner logs, and by contrast
//! on identical geometry:
//!
//! - local policy: a consistent Welcome beyond `--max-feed-rings` or
//!   `--max-region-bytes`, refused by `Welcome::validate` before anything
//!   is mapped ("exceeds the local layout limits");
//! - structure: an inconsistent Welcome (`Layout(Mismatch)`), refused
//!   whatever the limits;
//! - the files: a Welcome within the limits whose genuine, small V and R
//!   do not have the claimed sizes ("V/R refused: Size"), refused by
//!   `RunnerRegions::attach` before mapping.
//!
//! A large layout is only ever *claimed*: every V and R in these fixtures is
//! a genuine WP1 region whose geometry is computed with `Layout::new` and
//! capped (the harness refuses to create one above 32 MiB; ring strides are
//! 2 MiB-aligned), so nothing large is allocated on either side. The
//! descriptor count is checked before all of this.

use {
    super::terminate_cleanly,
    crate::harness::{
        EXIT_CLEAN, EXIT_PROTOCOL, EXIT_USAGE, Listener, Runner, RunnerArgs, TempDir, Validator,
        attach, connect, layout_config, limits,
    },
    mev_api::{
        control::{FRAME_HEADER_BYTES, Welcome},
        layout::{Layout, LayoutConfig, RunnerLayoutLimits},
        shm::Readiness,
    },
    std::{os::fd::AsRawFd, process::Command},
};

const POLICY: &str = "exceeds the local layout limits";
const FILE_SIZES: &str = "V/R refused: Size";
const STRUCTURE: &str = "invalid Welcome: Layout(Mismatch)";
const FD_COUNT: &str = "descriptors, expected 2";

/// Offset of `v_bytes` in the Welcome payload.
const WELCOME_V_BYTES: usize = 16;

fn runner_args(flags: &[&str]) -> RunnerArgs {
    RunnerArgs::placeholder("park:100", &[]).with_extra(flags)
}

/// The Welcome frame a validator would send for `claimed`.
fn welcome_for(claimed: &LayoutConfig, generation: u64) -> Vec<u8> {
    let layout = Layout::new(claimed).unwrap();
    let welcome = Welcome::new(generation, &layout, [0x1D; 32], "e2e-limits", &limits()).unwrap();
    let mut out = vec![0u8; Welcome::FRAME_BYTES];
    let len = welcome.encode_frame(&mut out).unwrap();
    out.truncate(len);
    out
}

fn feed(feed_ring_count: u32, feed_ring_bytes: u64) -> LayoutConfig {
    LayoutConfig {
        feed_ring_count,
        feed_ring_bytes,
        ..layout_config()
    }
}

/// The startup line shows the limits this process installed.
fn assert_installed(runner: &mut Runner, limits: RunnerLayoutLimits) {
    let want = format!(
        "mev-runner: layout limits: at most {} feed rings, {} bytes per region",
        limits.max_feed_rings, limits.max_region_bytes
    );
    runner.wait_for_line("the installed layout limits", |line| line == want);
}

fn limits_of(max_feed_rings: Option<u32>, max_region_bytes: Option<u64>) -> RunnerLayoutLimits {
    let defaults = RunnerLayoutLimits::default();
    RunnerLayoutLimits {
        max_feed_rings: max_feed_rings.unwrap_or(defaults.max_feed_rings),
        max_region_bytes: max_region_bytes.unwrap_or(defaults.max_region_bytes),
    }
}

/// A fresh runner with `flags` gets `welcome` (the genuine one for
/// `generation` if `None`) with `fds` (the genuine V and R if `None`);
/// it must exit 3 with `why` in its log, leaving the genuine R untouched.
fn refused(
    listener: &Listener,
    validator: &Validator,
    generation: u64,
    flags: &[&str],
    welcome: Option<Vec<u8>>,
    fds: Option<Vec<i32>>,
    why: &str,
) {
    let session = validator.session(generation);
    let (mut runner, peer) = connect(listener, &runner_args(flags));
    let welcome =
        welcome.unwrap_or_else(|| crate::harness::Peer::welcome_bytes(validator, &session));
    let fds = fds.unwrap_or_else(|| {
        vec![
            validator.region.fd().as_raw_fd(),
            session.region.fd().as_raw_fd(),
        ]
    });
    peer.send(&welcome, &fds);
    assert_eq!(
        runner.wait_exit(),
        EXIT_PROTOCOL,
        "{flags:?}: expected {why:?}"
    );
    let lines = runner.lines();
    assert!(
        lines.iter().any(|line| line.contains(why)),
        "{flags:?}: no {why:?} in {lines:#?}"
    );
    for other in [POLICY, FILE_SIZES, STRUCTURE, FD_COUNT] {
        if other != why {
            assert!(
                !lines.iter().any(|line| line.contains(other)),
                "{flags:?}: {other:?} as well as {why:?}: {lines:#?}"
            );
        }
    }
    assert_eq!(session.readiness(), Readiness::Pending);
    assert_eq!(session.heartbeat(), 0);
}

/// A fresh runner with `flags` attaches the genuine regions of `validator`
/// (R poisoned before, checked initialised after) and leaves with a
/// Goodbye; returns it for log checks.
fn attached(listener: &Listener, validator: &Validator, generation: u64, flags: &[&str]) -> Runner {
    let session = validator.session(generation);
    let (mut runner, mut peer) = attach(listener, validator, &session, &runner_args(flags), false);
    assert_eq!(session.readiness(), Readiness::Ready);
    terminate_cleanly(&mut runner, &mut peer, generation);
    runner
}

#[test]
fn the_feed_ring_limit_is_inclusive_configurable_and_checked_after_structure() {
    let dir = TempDir::new("klimit");
    let listener = Listener::bind(&dir);
    let validator = Validator::new();
    let k = validator.k();

    // Defaults, then a limit of exactly K.
    let mut runner = attached(&listener, &validator, 1, &[]);
    assert_installed(&mut runner, RunnerLayoutLimits::default());
    let exact = format!("--max-feed-rings={k}");
    let mut runner = attached(&listener, &validator, 2, &[&exact]);
    assert_installed(&mut runner, limits_of(Some(k), None));
    // One less: the same genuine regions are local policy.
    let below = format!("--max-feed-rings={}", k - 1);
    refused(&listener, &validator, 3, &[&below], None, None, POLICY);

    // Claimed geometry with the genuine small files. 1024 rings pass the
    // default policy and fail on the file sizes; 1025 are policy, unless
    // the limit is raised, and then the files again.
    let default_max = RunnerLayoutLimits::default().max_feed_rings;
    let at_default = welcome_for(&feed(default_max, 65_536), 4);
    refused(
        &listener,
        &validator,
        4,
        &[],
        Some(at_default),
        None,
        FILE_SIZES,
    );
    let over = |generation| welcome_for(&feed(default_max + 1, 65_536), generation);
    refused(&listener, &validator, 5, &[], Some(over(5)), None, POLICY);
    let raised = format!("--max-feed-rings={}", default_max + 1);
    refused(
        &listener,
        &validator,
        6,
        &[&raised],
        Some(over(6)),
        None,
        FILE_SIZES,
    );

    // The descriptor count comes first: an over-limit Welcome with one fd.
    let v_only = Some(vec![validator.region.fd().as_raw_fd()]);
    refused(
        &listener,
        &validator,
        7,
        &[],
        Some(over(7)),
        v_only,
        FD_COUNT,
    );

    // Normal operation under the raised limit: the genuine small regions
    // attach.
    let mut runner = attached(&listener, &validator, 11, &[&raised]);
    assert_installed(&mut runner, limits_of(Some(default_max + 1), None));

    // Structure before policy: the same over-limit claim with a `v_bytes`
    // that does not match its geometry is a mismatch under any limit.
    for (generation, flags) in [
        (8, vec![]),
        (9, vec![raised.as_str()]),
        (10, vec![below.as_str()]),
    ] {
        let mut bytes = over(generation);
        let at = FRAME_HEADER_BYTES + WELCOME_V_BYTES;
        let v_bytes = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        bytes[at..at + 8].copy_from_slice(&(v_bytes + 4096).to_le_bytes());
        refused(
            &listener,
            &validator,
            generation,
            &flags,
            Some(bytes),
            None,
            STRUCTURE,
        );
    }
}

/// Caps of 0 are accepted and deny every Welcome, as policy, before any
/// file is looked at.
#[test]
fn a_cap_of_zero_denies_every_welcome_as_policy() {
    let dir = TempDir::new("zero");
    let listener = Listener::bind(&dir);
    let validator = Validator::new();
    for (generation, flag) in [(1, "--max-feed-rings=0"), (2, "--max-region-bytes=0")] {
        refused(
            &listener,
            &validator,
            generation,
            &[flag],
            None,
            None,
            POLICY,
        );
    }
}

/// The region limit is inclusive and applies to V and to R each: tested
/// with a V-dominant and an R-dominant genuine layout, then raised past the
/// default for a claimed V and a claimed R of more than 16 GiB.
#[test]
fn the_region_limit_is_inclusive_for_v_and_for_r_and_can_be_raised() {
    let dir = TempDir::new("rlimit");
    let listener = Listener::bind(&dir);

    // V-dominant: the usual layout.
    let validator = Validator::new();
    let (v, r) = (
        validator.region.layout().v_bytes(),
        validator.region.layout().r_bytes(),
    );
    assert!(v > r + 1, "V {v} R {r}");
    let exact = format!("--max-region-bytes={v}");
    let mut runner = attached(&listener, &validator, 1, &[&exact]);
    assert_installed(&mut runner, limits_of(None, Some(v)));
    let below = format!("--max-region-bytes={}", v - 1);
    refused(&listener, &validator, 2, &[&below], None, None, POLICY);

    // R-dominant: few small feed rings, a 16 MiB inject ring (R only).
    // Every ring stride is aligned to 2 MiB, so check the WP1 geometry
    // before anything is allocated.
    let r_dominant = LayoutConfig {
        feed_ring_count: 4,
        feed_ring_bytes: 4096,
        inject_ring_bytes: 16 << 20,
        query_ring_bytes: 4096,
    };
    let geometry = Layout::new(&r_dominant).unwrap();
    let (v, r) = (geometry.v_bytes(), geometry.r_bytes());
    assert!(r > v + 1, "V {v} R {r}");
    let validator = Validator::with_config(&r_dominant);
    assert_eq!(validator.region.layout().r_bytes(), r);
    let exact = format!("--max-region-bytes={r}");
    attached(&listener, &validator, 1, &[&exact]);
    let below = format!("--max-region-bytes={}", r - 1);
    refused(&listener, &validator, 2, &[&below], None, None, POLICY);

    // Raised: a claimed V of 16 GiB + 4 MiB, and a claimed R of more than
    // 16 GiB, are policy by default and pass it under 32 GiB, failing then
    // on the genuine small files.
    let default_bytes = RunnerLayoutLimits::default().max_region_bytes;
    let big_v = feed(16, 1 << 30);
    let big_r = LayoutConfig {
        inject_ring_bytes: 16 << 30,
        ..layout_config()
    };
    for (claimed, base) in [(big_v, 3), (big_r, 5)] {
        let claimed_layout = Layout::new(&claimed).unwrap();
        assert!(claimed_layout.v_bytes().max(claimed_layout.r_bytes()) > default_bytes);
        assert!(claimed_layout.v_bytes().max(claimed_layout.r_bytes()) <= 32 << 30);
        refused(
            &listener,
            &validator,
            base,
            &[],
            Some(welcome_for(&claimed, base)),
            None,
            POLICY,
        );
        let raised = format!("--max-region-bytes={}", 32u64 << 30);
        refused(
            &listener,
            &validator,
            base + 1,
            &[&raised],
            Some(welcome_for(&claimed, base + 1)),
            None,
            FILE_SIZES,
        );
    }
}

/// Bad values never get as far as loading or connecting; `--help` shows
/// both flags with their defaults, and `--module-sha256`.
#[test]
fn bad_limit_flags_are_usage_errors_and_help_names_the_defaults() {
    let dir = TempDir::new("lflags");
    let listener = Listener::bind(&dir);
    for flags in [
        &["--max-feed-rings=-1"][..],
        &["--max-feed-rings=4294967296"],
        &["--max-region-bytes=18446744073709551616"],
        &["--max-region-bytes=x"],
        &["--max-feed-rings=8", "--max-feed-rings=8"],
    ] {
        let mut runner = Runner::spawn(&listener.path, &runner_args(flags));
        assert_eq!(runner.wait_exit(), EXIT_USAGE, "{flags:?}");
        assert!(
            !runner
                .lines()
                .iter()
                .any(|line| line.contains("layout limits: at most")),
            "{flags:?}: limits installed from a bad command line"
        );
    }
    let help = Command::new(env!("CARGO_BIN_EXE_mev-runner"))
        .arg("--help")
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(EXIT_CLEAN));
    let text = String::from_utf8(help.stdout).unwrap();
    let defaults = RunnerLayoutLimits::default();
    for wanted in [
        "--max-feed-rings N".to_string(),
        "--max-region-bytes N".to_string(),
        "--module-sha256 <hex>".to_string(),
        format!("(default {})", defaults.max_feed_rings),
        format!("(default {})", defaults.max_region_bytes),
    ] {
        assert!(text.contains(&wanted), "no {wanted:?} in {text}");
    }
}
