//! The module configuration: the `key=value` lines the runner passes with
//! `--set key=value`. The accepted keys are documented at the crate root.

use {
    crate::Pubkey,
    core::fmt,
    mev_api::{
        abi::Config,
        wire::{
            MAX_SUBSCRIBE_ACCOUNTS, MAX_SUBSCRIBE_OWNER_PROGRAMS, SUB_DESHRED_ALL,
            SUB_FULL_WRITE_SET, SUB_WANT_DESHRED,
        },
    },
    std::collections::BTreeSet,
};

/// Seconds between two reports unless `stats_secs` says otherwise.
pub const DEFAULT_STATS_SECS: u64 = 10;

/// Every key the module accepts. Anything else fails `mev_create`.
pub const KEYS: [&str; 19] = [
    "owners",
    "accounts",
    "full_write_set",
    "want_deshred",
    "deshred_all",
    "max_account_bytes",
    "stats_secs",
    "burn_us",
    "hang_after",
    "echo_inject",
    "echo_amount_base",
    "changed_back",
    "cache",
    "cache_entries",
    "cache_bytes",
    "cache_label",
    "cache_empty",
    "cache_fill_dir",
    "pool_dump",
];

/// Test-only keys: accepted only by a build with the cargo feature
/// `test-args`, which is off by default. The normal build refuses them
/// like any unknown key.
#[cfg(feature = "test-args")]
pub const TEST_ONLY_KEYS: [&str; 2] = ["cache_assume_empty", "cache_kill_after"];
#[cfg(not(feature = "test-args"))]
pub const TEST_ONLY_KEYS: [&str; 0] = [];

/// Default of `cache_entries`.
pub const DEFAULT_CACHE_ENTRIES: u64 = 4096;
/// Default of `cache_bytes`.
pub const DEFAULT_CACHE_BYTES: u64 = 16 << 20;

/// The cache file of the pool set (`cache` and the keys that go with it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheSettings {
    pub path: String,
    pub entries: u64,
    pub bytes: u64,
    /// The operator's cluster label; a file with another one starts empty.
    pub label: String,
    /// Start with an empty file whatever it holds.
    pub empty: bool,
    /// Directory where `fill.request` and `fill.result` live for snapshot
    /// archive fills (pool cache design, part D). `None`: no archive fill.
    pub fill_dir: Option<String>,
    /// TEST ONLY (`cache_assume_empty`, feature `test-args`), in place of
    /// the first fill (pool cache design, part D): the test states that no
    /// account of the owner programs existed when the module first
    /// settled, so a file this start made, which has no last complete
    /// slot, counts as complete from there. It does nothing for a file
    /// that existed, and never clears the mark of missing entries.
    #[cfg(feature = "test-args")]
    pub test_only_assume_empty: bool,
    /// TEST ONLY (`cache_kill_after`, feature `test-args`), for tests of
    /// what a kill leaves: the process ends at this many points of cache
    /// writes after the file is open.
    #[cfg(feature = "test-args")]
    pub test_only_kill_after: Option<u64>,
}

/// The parsed configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Owner programs of the subscription, in order, without duplicates.
    pub owners: Vec<Pubkey>,
    /// Accounts of the subscription, in order, without duplicates.
    pub accounts: Vec<Pubkey>,
    /// `SubscribeHeader::flags`.
    pub sub_flags: u32,
    /// `SubscribeHeader::max_account_bytes`; the validator applies the lower
    /// of this and its own limit.
    pub max_account_bytes: u32,
    /// Report period; 0 starts no reporter (as the runner's own
    /// `--stats-secs 0`).
    pub stats_secs: u64,
    /// Busy time spent in every callback, in microseconds.
    pub burn_us: u64,
    /// Callbacks served before every later one blocks.
    pub hang_after: Option<u64>,
    pub echo_inject: bool,
    /// The amount of request `id` is `echo_amount_base + id` lamports.
    pub echo_amount_base: u64,
    /// With a value: once the mirror is settled after each subscription,
    /// ask `GetChangedAccounts` from this many slots below the root, for
    /// the owner programs of the subscription, and ask again by id for
    /// every bank the reply named as not frozen.
    pub changed_back: Option<u64>,
    /// With a value: the pool set (the accounts of `owners`) is kept in
    /// this cache file and the start sequence of a module with a cache
    /// runs; see [`crate::pools`].
    pub cache: Option<CacheSettings>,
    /// With a value: the pool set as of the root is written to this file
    /// whenever it changes, for comparisons in tests.
    pub pool_dump: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            owners: Vec::new(),
            accounts: Vec::new(),
            sub_flags: 0,
            max_account_bytes: u32::MAX,
            stats_secs: DEFAULT_STATS_SECS,
            burn_us: 0,
            hang_after: None,
            echo_inject: false,
            echo_amount_base: 0,
            changed_back: None,
            cache: None,
            pool_dump: None,
        }
    }
}

/// Why the configuration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsError {
    UnknownKey(String),
    /// The value of `key` is not what the key takes.
    Value {
        key: &'static str,
        value: String,
    },
    /// More keys than a subscription carries.
    TooMany {
        key: &'static str,
        max: u32,
    },
    /// `key` cannot be used without (or together with) `other`.
    Needs {
        key: &'static str,
        other: &'static str,
        together: bool,
    },
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey(key) => write!(f, "unknown configuration key {key:?}"),
            Self::Value { key, value } => write!(f, "invalid value {value:?} for {key}"),
            Self::TooMany { key, max } => write!(f, "{key}: more than {max} keys"),
            Self::Needs {
                key,
                other,
                together: true,
            } => write!(f, "{key} needs {other}"),
            Self::Needs { key, other, .. } => write!(f, "{key} cannot be used with {other}"),
        }
    }
}

impl Settings {
    pub fn parse(config: &Config<'_>) -> Result<Self, SettingsError> {
        if let Some((key, _)) = config
            .entries()
            .find(|(key, _)| !KEYS.contains(key) && !TEST_ONLY_KEYS.contains(key))
        {
            return Err(SettingsError::UnknownKey(key.to_owned()));
        }
        let defaults = Self::default();
        let mut sub_flags = 0;
        if flag(config, "full_write_set")? {
            sub_flags |= SUB_FULL_WRITE_SET;
        }
        if flag(config, "want_deshred")? {
            sub_flags |= SUB_WANT_DESHRED;
        }
        if flag(config, "deshred_all")? {
            if sub_flags & SUB_WANT_DESHRED == 0 {
                return Err(SettingsError::Needs {
                    key: "deshred_all",
                    other: "want_deshred",
                    together: true,
                });
            }
            sub_flags |= SUB_DESHRED_ALL;
        }
        let max_account_bytes = match config.get("max_account_bytes") {
            None => defaults.max_account_bytes,
            Some(value) => value
                .parse::<u32>()
                .ok()
                .filter(|_| decimal(value))
                .ok_or_else(|| invalid("max_account_bytes", value))?,
        };
        let stats_secs = number(config, "stats_secs", defaults.stats_secs)?;
        let changed_back = match config.get("changed_back") {
            None => None,
            Some(_) => Some(number(config, "changed_back", 0)?),
        };
        let cache = cache_settings(config)?;
        if cache.is_some() && changed_back.is_some() {
            // Both would own the one `GetChangedAccounts` that is out.
            return Err(SettingsError::Needs {
                key: "cache",
                other: "changed_back",
                together: false,
            });
        }
        Ok(Self {
            owners: keys(config, "owners", MAX_SUBSCRIBE_OWNER_PROGRAMS)?,
            accounts: keys(config, "accounts", MAX_SUBSCRIBE_ACCOUNTS)?,
            sub_flags,
            max_account_bytes,
            stats_secs,
            burn_us: number(config, "burn_us", defaults.burn_us)?,
            hang_after: match config.get("hang_after") {
                None => None,
                Some(_) => Some(number(config, "hang_after", 0)?),
            },
            echo_inject: flag(config, "echo_inject")?,
            echo_amount_base: number(config, "echo_amount_base", defaults.echo_amount_base)?,
            changed_back,
            cache,
            pool_dump: config
                .get("pool_dump")
                .filter(|path| !path.is_empty())
                .map(str::to_owned),
        })
    }
}

/// The keys of the cache file. Those that only say how to use it are
/// refused without `cache`.
fn cache_settings(config: &Config<'_>) -> Result<Option<CacheSettings>, SettingsError> {
    let Some(path) = config.get("cache") else {
        let with_cache = [
            "cache_entries",
            "cache_bytes",
            "cache_label",
            "cache_empty",
            "cache_fill_dir",
        ];
        for key in with_cache.into_iter().chain(TEST_ONLY_KEYS) {
            if config.get(key).is_some() {
                return Err(SettingsError::Needs {
                    key,
                    other: "cache",
                    together: true,
                });
            }
        }
        return Ok(None);
    };
    if path.is_empty() {
        return Err(invalid("cache", path));
    }
    let fill_dir = match config.get("cache_fill_dir") {
        None => None,
        Some("") => return Err(invalid("cache_fill_dir", "")),
        Some(dir) => Some(dir.to_owned()),
    };
    let label = config.get("cache_label").unwrap_or_default();
    if label.len() > mev_pool_cache::file::MAX_LABEL_BYTES {
        return Err(invalid("cache_label", label));
    }
    let positive = |key: &'static str, default: u64| -> Result<u64, SettingsError> {
        let value = number(config, key, default)?;
        if value == 0 {
            return Err(invalid(key, "0"));
        }
        Ok(value)
    };
    Ok(Some(CacheSettings {
        path: path.to_owned(),
        entries: positive("cache_entries", DEFAULT_CACHE_ENTRIES)?,
        bytes: positive("cache_bytes", DEFAULT_CACHE_BYTES)?,
        label: label.to_owned(),
        empty: flag(config, "cache_empty")?,
        fill_dir,
        #[cfg(feature = "test-args")]
        test_only_assume_empty: flag(config, "cache_assume_empty")?,
        #[cfg(feature = "test-args")]
        test_only_kill_after: match config.get("cache_kill_after") {
            None => None,
            Some(_) => Some(number(config, "cache_kill_after", 0)?),
        },
    }))
}

fn invalid(key: &'static str, value: &str) -> SettingsError {
    SettingsError::Value {
        key,
        value: value.to_owned(),
    }
}

/// ASCII digits only: no sign, no blank.
fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn flag(config: &Config<'_>, key: &'static str) -> Result<bool, SettingsError> {
    match config.get(key) {
        None | Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(value) => Err(invalid(key, value)),
    }
}

fn number(config: &Config<'_>, key: &'static str, default: u64) -> Result<u64, SettingsError> {
    match config.get(key) {
        None => Ok(default),
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|_| decimal(value))
            .ok_or_else(|| invalid(key, value)),
    }
}

fn keys(config: &Config<'_>, key: &'static str, max: u32) -> Result<Vec<Pubkey>, SettingsError> {
    let Some(value) = config.get(key) else {
        return Ok(Vec::new());
    };
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in value.split(',') {
        let parsed = parse_hex_key(item).ok_or_else(|| invalid(key, item))?;
        if seen.insert(parsed) {
            out.push(parsed);
        }
    }
    if !u32::try_from(out.len()).is_ok_and(|len| len <= max) {
        return Err(SettingsError::TooMany { key, max });
    }
    Ok(out)
}

/// 64 hexadecimal digits, either case, nothing else.
pub fn parse_hex_key(text: &str) -> Option<Pubkey> {
    if text.len() != 64 {
        return None;
    }
    let pairs: &[[u8; 2]; 32] = text.as_bytes().as_chunks::<2>().0.try_into().ok()?;
    let mut key = [0u8; 32];
    for (out, [high, low]) in key.iter_mut().zip(pairs) {
        *out = nibble(*high)?.wrapping_mul(16) | nibble(*low)?;
    }
    Some(key)
}

fn nibble(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// Lowercase hex of a key, for logs.
pub fn hex_key(key: &Pubkey) -> String {
    use fmt::Write;
    let mut out = String::with_capacity(64);
    for byte in key {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Settings, SettingsError> {
        Settings::parse(&Config::parse(text.as_bytes()).unwrap())
    }

    /// `[1; 32]`.
    fn a() -> String {
        "01".repeat(32)
    }

    /// `[0xAB; 32]` in mixed case.
    fn b() -> String {
        format!("AB{}AB", "ab".repeat(30))
    }

    #[test]
    fn defaults_are_off() {
        let settings = parse("").unwrap();
        assert_eq!(settings, Settings::default());
        assert!(!settings.echo_inject);
        assert_eq!(settings.hang_after, None);
        assert_eq!(settings.burn_us, 0);
        assert_eq!(settings.stats_secs, DEFAULT_STATS_SECS);
    }

    #[test]
    fn keys_are_hex_comma_separated_and_deduplicated() {
        let (a, b) = (a(), b());
        let settings = parse(&format!("accounts={a},{b},{a}\nowners={b}\n")).unwrap();
        assert_eq!(settings.accounts, vec![[1; 32], [0xAB; 32]]);
        assert_eq!(settings.owners, vec![[0xAB; 32]]);
        assert_eq!(parse("accounts=").unwrap().accounts, Vec::<Pubkey>::new());
        assert_eq!(hex_key(&[0xAB; 32]), b.to_lowercase());
    }

    #[test]
    fn malformed_keys_are_refused() {
        let a = a();
        for bad in [
            a[..63].to_owned(),
            format!("{a}0"),
            format!("{}g", &a[..63]),
            format!("+{}", &a[..63]),
            format!("{a},"),
            format!(" {a}"),
        ] {
            assert!(
                matches!(
                    parse(&format!("accounts={bad}")),
                    Err(SettingsError::Value {
                        key: "accounts",
                        ..
                    })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn owner_bound_is_the_subscription_bound() {
        let owners: Vec<String> = (0..=256u32)
            .map(|i| {
                hex_key(&{
                    let mut key = [0u8; 32];
                    key[..4].copy_from_slice(&i.to_le_bytes());
                    key
                })
            })
            .collect();
        assert_eq!(
            parse(&format!("owners={}", owners.join(","))),
            Err(SettingsError::TooMany {
                key: "owners",
                max: 256
            })
        );
        assert_eq!(
            parse(&format!("owners={}", owners[..256].join(",")))
                .unwrap()
                .owners
                .len(),
            256
        );
    }

    #[test]
    fn flags_and_numbers() {
        // One line per literal: no string continuation a formatter can
        // rewrap.
        let settings = parse(concat!(
            "full_write_set=1\n",
            "want_deshred=1\n",
            "max_account_bytes=4096\n",
            "stats_secs=2\n",
            "burn_us=50\n",
            "hang_after=0\n",
            "echo_inject=1\n",
            "echo_amount_base=7\n",
        ))
        .unwrap();
        assert_eq!(settings.sub_flags, SUB_FULL_WRITE_SET | SUB_WANT_DESHRED);
        assert_eq!(settings.max_account_bytes, 4096);
        assert_eq!(settings.stats_secs, 2);
        assert_eq!(settings.burn_us, 50);
        assert_eq!(settings.hang_after, Some(0));
        assert!(settings.echo_inject);
        assert_eq!(settings.echo_amount_base, 7);
        // 0 disables the reporter; any period is accepted.
        assert_eq!(parse("stats_secs=0").unwrap().stats_secs, 0);
        assert_eq!(
            parse("stats_secs=18446744073709551615").unwrap().stats_secs,
            u64::MAX
        );
        // The last of a repeated key wins, as in `Config::get`.
        assert!(!parse("echo_inject=1\necho_inject=0").unwrap().echo_inject);
    }

    #[test]
    fn bad_values_and_unknown_keys_are_refused() {
        for text in [
            "echo_inject=yes",
            "echo_inject=",
            "burn_us=-1",
            "burn_us=+1",
            "burn_us= 1",
            "hang_after=",
            "stats_secs=",
            "stats_secs=18446744073709551616",
            "max_account_bytes=4294967296",
        ] {
            assert!(
                matches!(parse(text), Err(SettingsError::Value { .. })),
                "{text}"
            );
        }
        assert_eq!(
            parse("echo=1"),
            Err(SettingsError::UnknownKey("echo".to_owned()))
        );
    }
}
