//! Command line (design 7):
//!
//! ```text
//! mev-runner --socket <path> --module <lib.so> [--module-sha256 <hex>]
//!            [--set k=v]... [--cpu N] [--idle spin|park:<us>[,after:<us>]]
//!            [--stats-secs N] [--max-feed-rings N] [--max-region-bytes N]
//! ```
//!
//! Every value is validated here, before anything is loaded or connected.
//! The module is chosen once per process; there is no reload: a new module
//! or a new configuration takes a restart.
//!
//! `--module-sha256` pins the module file (design 28.4): 64 hexadecimal
//! digits, either case. Only the file itself is covered, see
//! [`crate::module`].
//!
//! `--max-feed-rings` and `--max-region-bytes` set this process's
//! [`RunnerLayoutLimits`] (design 17.7): the largest K and the largest V and
//! R, each inclusive, that a Welcome may claim. Unset values keep WP1's
//! defaults ([`RunnerLayoutLimits::default`]); `main` installs the result
//! before anything can read the limits. 0 is accepted and denies every
//! Welcome.

use {
    mev_api::{abi::Config, layout::RunnerLayoutLimits},
    std::{
        ffi::{OsStr, OsString},
        path::{Path, PathBuf},
    },
};

/// The command line, with the layout-limit defaults of this build.
pub fn usage() -> String {
    let defaults = RunnerLayoutLimits::default();
    format!(
        "usage: mev-runner --socket <path> --module <lib.so> [--module-sha256 <hex>] [--set \
         k=v]... [--cpu N] [--idle spin|park:<us>[,after:<us>]] [--stats-secs N] \
         [--max-feed-rings N] [--max-region-bytes N]\n  --module-sha256 <hex> load the module \
         only if the SHA-256 of its file is this, 64 hexadecimal digits; libraries it depends on \
         are not covered (default: not checked)\n  --idle spin           poll all the time, using \
         a whole CPU\n  --idle park:<us>[,after:<us>]  poll until nothing was delivered for the \
         after time (default {DEFAULT_PARK_AFTER_US}; 0: do not poll), then sleep up to the park \
         time at once (default park:{DEFAULT_PARK_US})\n  --max-feed-rings N    largest feed ring \
         count (K) a Welcome may claim, inclusive (default {})\n  --max-region-bytes N  largest \
         size of V and of R, each, in bytes, inclusive (default {})",
        defaults.max_feed_rings, defaults.max_region_bytes
    )
}

/// Highest CPU number `--cpu` accepts (the affinity mask holds 1024).
pub const MAX_CPU: usize = 1023;

pub const DEFAULT_PARK_US: u64 = 100;
/// How long the runner polls after a delivery before it parks (design 32).
pub const DEFAULT_PARK_AFTER_US: u64 = 50;
pub const DEFAULT_STATS_SECS: u64 = 10;

/// What the feed thread does when every ring is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Idle {
    /// Busy-poll the rings; `feed_parked` stays 0.
    Spin,
    /// Park on the feed futex (design 4.3). Any value is accepted; each wait
    /// is capped at 500 ms and at the next heartbeat by the feed loop.
    /// `park:0` arms `feed_parked`, re-checks and returns without sleeping:
    /// a poll that still follows the park protocol.
    ///
    /// The feed parks only when it delivered nothing for `after_ns`, and
    /// polls as [`Idle::Spin`] does until then (design 32). 0 parks on the
    /// first empty sweep.
    Park { timeout_ns: u64, after_ns: u64 },
}

impl Default for Idle {
    fn default() -> Self {
        Self::Park {
            timeout_ns: DEFAULT_PARK_US.saturating_mul(1_000),
            after_ns: DEFAULT_PARK_AFTER_US.saturating_mul(1_000),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub socket: PathBuf,
    /// Never a bare file name, so `dlopen` does not search library paths.
    pub module: PathBuf,
    /// The SHA-256 the module file must have; `None`: not checked.
    pub module_sha256: Option<[u8; 32]>,
    /// `key=value\n` lines in command-line order, passed to `mev_create`.
    pub module_config: Vec<u8>,
    pub cpu: Option<usize>,
    pub idle: Idle,
    /// 0 disables the periodic stats line; a final one is always printed.
    pub stats_secs: u64,
    /// What this process accepts from a Welcome; installed by `main`.
    pub layout_limits: RunnerLayoutLimits,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    Run(Settings),
    Help,
}

fn utf8<'a>(flag: &str, value: &'a OsStr) -> Result<&'a str, String> {
    value
        .to_str()
        .ok_or_else(|| format!("{flag}: value is not UTF-8"))
}

fn parse_idle(text: &str) -> Result<Idle, String> {
    if text == "spin" {
        return Ok(Idle::Spin);
    }
    let mut parts = text.split(',');
    let Some(park) = parts.next().and_then(|part| part.strip_prefix("park:")) else {
        return Err(format!(
            "--idle: expected spin or park:<us>[,after:<us>], got {text:?}"
        ));
    };
    let timeout_ns = parse_us("--idle park", park)?;
    let mut after_ns = None;
    for part in parts {
        let Some(after) = part.strip_prefix("after:") else {
            return Err(format!(
                "--idle: expected after:<us> after park:<us>, got {part:?} in {text:?}"
            ));
        };
        if after_ns.is_some() {
            return Err(format!("--idle: after given twice in {text:?}"));
        }
        after_ns = Some(parse_us("--idle after", after)?);
    }
    Ok(Idle::Park {
        timeout_ns,
        after_ns: after_ns.unwrap_or(DEFAULT_PARK_AFTER_US.saturating_mul(1_000)),
    })
}

/// Microseconds, as the nanoseconds the feed loop works in.
fn parse_us(flag: &str, text: &str) -> Result<u64, String> {
    let us = parse_u64(flag, text)?;
    us.checked_mul(1_000)
        .ok_or_else(|| format!("{flag}: {us} µs does not fit in u64 nanoseconds"))
}

/// Plain decimal digits only: no sign, no whitespace, no prefix.
fn parse_u64(flag: &str, text: &str) -> Result<u64, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{flag}: {text:?} is not a decimal number"));
    }
    text.parse()
        .map_err(|_| format!("{flag}: {text:?} is out of range"))
}

/// Exactly 64 hexadecimal digits: no prefix, no whitespace.
fn parse_sha256(flag: &str, text: &str) -> Result<[u8; 32], String> {
    let mut digest = [0u8; 32];
    hex::decode_to_slice(text, &mut digest)
        .map_err(|_| format!("{flag}: expected 64 hexadecimal digits, got {text:?}"))?;
    Ok(digest)
}

fn parse_set(text: &str, config: &mut Vec<u8>) -> Result<(), String> {
    let Some((key, _)) = text.split_once('=') else {
        return Err(format!("--set: expected key=value, got {text:?}"));
    };
    if key.is_empty() {
        return Err(format!("--set: empty key in {text:?}"));
    }
    if text.contains('\n') || text.contains('\0') {
        return Err(format!("--set: newline or NUL in {text:?}"));
    }
    // No policy cap: the configuration is bounded by the command line the
    // kernel accepted, and a module may take large subscriptions this way.
    config
        .len()
        .checked_add(text.len())
        .and_then(|len| len.checked_add(1))
        .ok_or("--set: module configuration too large")?;
    config.extend_from_slice(text.as_bytes());
    config.push(b'\n');
    Ok(())
}

/// A module path `dlopen` takes literally: a bare name is made relative to
/// the working directory instead of being searched for.
fn module_path(value: &OsStr) -> PathBuf {
    let path = Path::new(value);
    if path.components().count() == 1 && path.is_relative() {
        Path::new(".").join(path)
    } else {
        path.to_path_buf()
    }
}

fn set_once<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{flag} given more than once"));
    }
    *slot = Some(value);
    Ok(())
}

/// Parses the arguments after the program name.
pub fn parse<I>(args: I) -> Result<Parsed, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let mut socket = None;
    let mut module = None;
    let mut module_sha256 = None;
    let mut cpu = None;
    let mut idle = None;
    let mut stats_secs = None;
    let mut max_feed_rings = None;
    let mut max_region_bytes = None;
    let mut module_config = Vec::new();

    while let Some(arg) = args.next() {
        let Some(text) = arg.to_str() else {
            return Err(format!("unexpected argument {arg:?}"));
        };
        if text == "--help" || text == "-h" {
            return Ok(Parsed::Help);
        }
        // `--flag=value` or `--flag value`.
        let (flag, inline) = match text.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(OsString::from(value))),
            _ => (text, None),
        };
        let flag = flag.to_string();
        if !matches!(
            flag.as_str(),
            "--socket"
                | "--module"
                | "--module-sha256"
                | "--set"
                | "--cpu"
                | "--idle"
                | "--stats-secs"
                | "--max-feed-rings"
                | "--max-region-bytes"
        ) {
            return Err(format!("unknown argument {text:?}"));
        }
        let value = match inline {
            Some(value) => value,
            None => args.next().ok_or_else(|| format!("{flag} needs a value"))?,
        };
        if value.is_empty() {
            return Err(format!("{flag}: empty value"));
        }
        match flag.as_str() {
            "--socket" => set_once(&mut socket, &flag, PathBuf::from(value))?,
            "--module" => set_once(&mut module, &flag, module_path(&value))?,
            "--module-sha256" => {
                let digest = parse_sha256(&flag, utf8(&flag, &value)?)?;
                set_once(&mut module_sha256, &flag, digest)?;
            }
            "--set" => parse_set(utf8(&flag, &value)?, &mut module_config)?,
            "--cpu" => {
                let number = parse_u64(&flag, utf8(&flag, &value)?)?;
                let number = usize::try_from(number)
                    .ok()
                    .filter(|number| *number <= MAX_CPU)
                    .ok_or_else(|| format!("--cpu: {number} is above {MAX_CPU}"))?;
                set_once(&mut cpu, &flag, number)?;
            }
            "--idle" => set_once(&mut idle, &flag, parse_idle(utf8(&flag, &value)?)?)?,
            "--stats-secs" => {
                let secs = parse_u64(&flag, utf8(&flag, &value)?)?;
                // The feed loop works in nanoseconds.
                if secs.checked_mul(1_000_000_000).is_none() {
                    return Err(format!(
                        "--stats-secs: {secs} s does not fit in u64 nanoseconds"
                    ));
                }
                set_once(&mut stats_secs, &flag, secs)?;
            }
            "--max-feed-rings" => {
                let rings = parse_u64(&flag, utf8(&flag, &value)?)?;
                let rings = u32::try_from(rings)
                    .map_err(|_| format!("{flag}: {rings} does not fit in u32"))?;
                set_once(&mut max_feed_rings, &flag, rings)?;
            }
            "--max-region-bytes" => {
                let bytes = parse_u64(&flag, utf8(&flag, &value)?)?;
                set_once(&mut max_region_bytes, &flag, bytes)?;
            }
            _ => return Err(format!("unknown argument {text:?}")),
        }
    }

    let socket = socket.ok_or("--socket is required")?;
    let module = module.ok_or("--module is required")?;
    // What `mev_create` gets must be what the module's parser accepts.
    Config::parse(&module_config)
        .map_err(|error| format!("--set: module configuration rejected: {error:?}"))?;
    Ok(Parsed::Run(Settings {
        socket,
        module,
        module_sha256,
        module_config,
        cpu,
        idle: idle.unwrap_or_default(),
        stats_secs: stats_secs.unwrap_or(DEFAULT_STATS_SECS),
        layout_limits: layout_limits(max_feed_rings, max_region_bytes),
    }))
}

/// WP1's defaults with the values given on the command line.
fn layout_limits(max_feed_rings: Option<u32>, max_region_bytes: Option<u64>) -> RunnerLayoutLimits {
    let defaults = RunnerLayoutLimits::default();
    RunnerLayoutLimits {
        max_feed_rings: max_feed_rings.unwrap_or(defaults.max_feed_rings),
        max_region_bytes: max_region_bytes.unwrap_or(defaults.max_region_bytes),
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Result<Settings, String> {
        match parse(args.iter().map(OsString::from))? {
            Parsed::Run(settings) => Ok(settings),
            Parsed::Help => Err("help".to_string()),
        }
    }

    const BASE: [&str; 4] = ["--socket", "/tmp/s", "--module", "/lib/m.so"];

    fn with(extra: &[&str]) -> Result<Settings, String> {
        let mut args = BASE.to_vec();
        args.extend_from_slice(extra);
        run(&args)
    }

    #[test]
    fn minimal_command_line_uses_defaults() {
        let settings = with(&[]).unwrap();
        assert_eq!(settings.socket, PathBuf::from("/tmp/s"));
        assert_eq!(settings.module, PathBuf::from("/lib/m.so"));
        assert_eq!(settings.module_sha256, None);
        assert!(settings.module_config.is_empty());
        assert_eq!(settings.cpu, None);
        assert_eq!(
            settings.idle,
            Idle::Park {
                timeout_ns: 100_000,
                after_ns: 50_000,
            }
        );
        assert_eq!(settings.stats_secs, DEFAULT_STATS_SECS);
        assert_eq!(settings.layout_limits, RunnerLayoutLimits::default());
    }

    #[test]
    fn a_module_digest_is_exactly_64_hex_digits_given_once() {
        let mut expected = [0xABu8; 32];
        expected[0] = 0x01;
        let lower = format!("01{}", "ab".repeat(31));
        let upper = lower.to_uppercase();
        for text in [&lower, &upper] {
            let settings = with(&["--module-sha256", text]).unwrap();
            assert_eq!(settings.module_sha256, Some(expected));
            let settings = with(&[&format!("--module-sha256={text}")]).unwrap();
            assert_eq!(settings.module_sha256, Some(expected));
        }
        let wide = "é".repeat(32);
        let not_hex = format!("{}g", &lower[..63]);
        let prefixed = format!("0x{}", &lower[..62]);
        let spaced = format!(" {}", &lower[..63]);
        let long = format!("{lower}00");
        for bad in [
            "",
            "ab",
            &lower[..63],
            &lower[..62],
            &long,
            &not_hex,
            &prefixed,
            &spaced,
            &wide,
        ] {
            assert!(with(&["--module-sha256", bad]).is_err(), "{bad:?}");
        }
        assert!(with(&["--module-sha256"]).is_err());
        assert!(with(&["--module-sha256", &lower, "--module-sha256", &lower]).is_err());
        assert!(usage().contains("--module-sha256 <hex>"));
    }

    #[test]
    fn layout_limits_override_each_dimension_alone() {
        let defaults = RunnerLayoutLimits::default();
        let rings = with(&["--max-feed-rings", "6"]).unwrap().layout_limits;
        assert_eq!(
            rings,
            RunnerLayoutLimits {
                max_feed_rings: 6,
                ..defaults
            }
        );
        let bytes = with(&["--max-region-bytes=34359738368"])
            .unwrap()
            .layout_limits;
        assert_eq!(
            bytes,
            RunnerLayoutLimits {
                max_region_bytes: 32 << 30,
                ..defaults
            }
        );
        let both = with(&[
            "--max-feed-rings=4294967295",
            "--max-region-bytes",
            "18446744073709551615",
        ])
        .unwrap()
        .layout_limits;
        assert_eq!(
            both,
            RunnerLayoutLimits {
                max_feed_rings: u32::MAX,
                max_region_bytes: u64::MAX,
            }
        );
        // 0 is a valid policy: deny every Welcome.
        let zero = with(&["--max-feed-rings=0", "--max-region-bytes=0"])
            .unwrap()
            .layout_limits;
        assert_eq!(
            zero,
            RunnerLayoutLimits {
                max_feed_rings: 0,
                max_region_bytes: 0,
            }
        );
        for bad in [
            &["--max-feed-rings", "4294967296"][..],
            &["--max-feed-rings", "-1"],
            &["--max-feed-rings", "1k"],
            &["--max-feed-rings", "4", "--max-feed-rings", "4"],
            &["--max-region-bytes", "18446744073709551616"],
            &["--max-region-bytes", " 1"],
            &["--max-region-bytes=1", "--max-region-bytes=2"],
            &["--max-region-bytes"],
        ] {
            assert!(with(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn usage_names_the_limit_flags_with_their_defaults() {
        let text = usage();
        let defaults = RunnerLayoutLimits::default();
        assert!(text.contains("--max-feed-rings N"), "{text}");
        assert!(text.contains("--max-region-bytes N"), "{text}");
        assert!(
            text.contains(&format!("(default {})", defaults.max_feed_rings)),
            "{text}"
        );
        assert!(
            text.contains(&format!("(default {})", defaults.max_region_bytes)),
            "{text}"
        );
    }

    #[test]
    fn every_flag_in_both_spellings() {
        let settings = with(&[
            "--set",
            "a=1",
            "--set=b=x=y",
            "--set",
            "empty=",
            "--cpu",
            "30",
            "--idle=park:250",
            "--stats-secs",
            "0",
        ])
        .unwrap();
        assert_eq!(settings.module_config, b"a=1\nb=x=y\nempty=\n");
        assert_eq!(settings.cpu, Some(30));
        assert_eq!(
            settings.idle,
            Idle::Park {
                timeout_ns: 250_000,
                after_ns: 50_000,
            }
        );
        assert_eq!(settings.stats_secs, 0);
        assert_eq!(with(&["--idle", "spin"]).unwrap().idle, Idle::Spin);
        let inline = run(&["--socket=/a", "--module=/b.so"]).unwrap();
        assert_eq!(inline.socket, PathBuf::from("/a"));
    }

    #[test]
    fn the_time_to_poll_before_a_park() {
        for (text, timeout_ns, after_ns) in [
            ("park:100", 100_000, 50_000),
            ("park:100,after:0", 100_000, 0),
            ("park:100,after:75", 100_000, 75_000),
            (
                "park:0,after:18446744073709551",
                0,
                18_446_744_073_709_551_000,
            ),
        ] {
            assert_eq!(
                with(&["--idle", text]).unwrap().idle,
                Idle::Park {
                    timeout_ns,
                    after_ns
                },
                "{text}"
            );
        }
        for (text, message) in [
            ("park:100,", "expected after:<us> after park:<us>, got \"\""),
            ("park:100,50", "got \"50\""),
            ("park:100,after", "got \"after\""),
            ("park:100,After:5", "got \"After:5\""),
            ("park:100, after:5", "got \" after:5\""),
            ("park:100,for:5", "got \"for:5\""),
            ("park:100,park:100", "got \"park:100\""),
            (
                "park:100,after:",
                "--idle after: \"\" is not a decimal number",
            ),
            (
                "park:100,after:-1",
                "--idle after: \"-1\" is not a decimal number",
            ),
            (
                "park:100,after:5us",
                "--idle after: \"5us\" is not a decimal number",
            ),
            ("park:100,after:5,after:5", "after given twice"),
            (
                "park:100,after:18446744073709552",
                "--idle after: 18446744073709552 µs does not fit",
            ),
            (
                "park:100,after:18446744073709551616",
                "--idle after: \"18446744073709551616\" is out of range",
            ),
            ("park:,after:5", "--idle park: \"\" is not a decimal number"),
            (
                "after:5,park:100",
                "expected spin or park:<us>[,after:<us>]",
            ),
            ("after:5", "expected spin or park:<us>[,after:<us>]"),
            ("spin,after:5", "expected spin or park:<us>[,after:<us>]"),
        ] {
            let error = with(&["--idle", text]).unwrap_err();
            assert!(error.contains(message), "{text}: {error}");
        }
    }

    #[test]
    fn bare_module_name_is_not_searched() {
        let settings = run(&["--socket", "/s", "--module", "libm.so"]).unwrap();
        assert_eq!(settings.module, PathBuf::from("./libm.so"));
        let settings = run(&["--socket", "/s", "--module", "dir/libm.so"]).unwrap();
        assert_eq!(settings.module, PathBuf::from("dir/libm.so"));
    }

    #[test]
    fn invalid_command_lines_are_refused() {
        for bad in [
            &["--socket", "/s"][..],
            &["--module", "/m.so"],
            &["--socket", "/s", "--socket", "/t", "--module", "/m.so"],
            &["--socket", "/s", "--module", "/m.so", "--module", "/n.so"],
            &["--socket", "/s", "--module"],
            &["--socket", "", "--module", "/m.so"],
            &["--socket", "/s", "--module", "/m.so", "extra"],
            &["--socket", "/s", "--module", "/m.so", "--bogus", "1"],
        ] {
            assert!(run(bad).is_err(), "{bad:?}");
        }
        for extra in [
            &["--set", "novalue"][..],
            &["--set", "=v"],
            &["--set", "k=a\nb"],
            &["--cpu", "-1"],
            &["--cpu", "+3"],
            &["--cpu", " 3"],
            &["--cpu", "1024"],
            &["--cpu", "1", "--cpu", "2"],
            &["--idle", "park"],
            &["--idle", "park:"],
            &["--idle", "park:18446744073709552"],
            &["--idle", "sleep"],
            &["--idle", "spin", "--idle", "spin"],
            &["--stats-secs", "18446744074"],
            &["--stats-secs", "x"],
        ] {
            assert!(with(extra).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn long_waits_and_large_configurations_are_accepted() {
        // Above the 500 ms park cap: accepted, the feed loop caps each wait.
        assert_eq!(
            with(&["--idle", "park:10000000"]).unwrap().idle,
            Idle::Park {
                timeout_ns: 10_000_000_000,
                after_ns: 50_000,
            }
        );
        assert_eq!(
            with(&["--idle", "park:0"]).unwrap().idle,
            Idle::Park {
                timeout_ns: 0,
                after_ns: 50_000,
            }
        );
        assert_eq!(
            with(&["--stats-secs", "604800"]).unwrap().stats_secs,
            604_800
        );
        // Several MiB of configuration, as a large subscription would need.
        let long = format!("accounts={}", "a".repeat(3 << 20));
        let settings = with(&["--set", &long, "--set", "b=1"]).unwrap();
        assert_eq!(settings.module_config.len(), long.len() + 1 + 4);
    }

    #[test]
    fn help_wins() {
        assert_eq!(
            parse(["--help"].iter().map(OsString::from)),
            Ok(Parsed::Help)
        );
    }
}
