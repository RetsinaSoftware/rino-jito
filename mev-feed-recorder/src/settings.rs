//! The settings file. Its keys are documented at the crate root.

use {
    core::fmt,
    mev_api::wire::{
        MAX_SUBSCRIBE_ACCOUNTS, MAX_SUBSCRIBE_OWNER_PROGRAMS, SUB_DESHRED_ALL, SUB_FULL_WRITE_SET,
        SUB_WANT_DESHRED,
    },
    mev_feed_file::BLOCK_MAX,
    std::{
        collections::{BTreeMap, BTreeSet},
        path::{Path, PathBuf},
    },
};

pub type Pubkey = [u8; 32];

pub const DEFAULT_BUFFER_BYTES: u64 = 512 << 20;
/// Sixteen blocks: below that the part kept for bank events is nothing.
pub const MIN_BUFFER_BYTES: u64 = 16 * BLOCK_MAX as u64;
pub const DEFAULT_SEGMENT_BYTES: u64 = 4 << 30;
pub const MIN_SEGMENT_BYTES: u64 = 4 * BLOCK_MAX as u64;
pub const DEFAULT_STATS_SECS: u64 = 10;
/// Most keys read with `GetAccounts`.
pub const MAX_KEYS: usize = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub owners: Vec<Pubkey>,
    pub accounts: Vec<Pubkey>,
    /// `SubscribeHeader::flags`.
    pub sub_flags: u32,
    pub max_account_bytes: u32,
    pub dir: PathBuf,
    /// At least one of the two is given.
    pub max_bytes: Option<u64>,
    pub max_secs: Option<u64>,
    pub min_free_bytes: u64,
    /// The accounts of the subscription and the keys of `keys_file`.
    pub keys: Vec<Pubkey>,
    pub buffer_bytes: u64,
    pub segment_bytes: u64,
    /// 0: no periodic line.
    pub stats_secs: u64,
}

#[derive(Debug)]
pub enum SettingsError {
    Read(PathBuf, std::io::Error),
    /// A line that is not `key=value`.
    Line(usize),
    Unknown(String),
    Twice(String),
    Missing(&'static str),
    Value {
        key: &'static str,
        value: String,
        takes: &'static str,
    },
    TooMany(&'static str, usize),
    /// Nothing is subscribed.
    Nothing,
    KeysFile(PathBuf, usize),
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(path, error) => write!(f, "{}: {error}", path.display()),
            Self::Line(line) => write!(f, "line {line} is not key=value"),
            Self::Unknown(key) => write!(f, "unknown key {key:?}"),
            Self::Twice(key) => write!(f, "{key} is given twice"),
            Self::Missing(what) => write!(f, "{what} must be given"),
            Self::Value { key, value, takes } => {
                write!(f, "{key}: {value:?} is not {takes}")
            }
            Self::TooMany(key, max) => write!(f, "{key}: more than {max} keys"),
            Self::Nothing => write!(
                f,
                "nothing is subscribed: give owners, accounts, full_write_set=1 or want_deshred=1"
            ),
            Self::KeysFile(path, line) => write!(
                f,
                "{}: line {line} is not a key of 64 hexadecimal digits",
                path.display()
            ),
        }
    }
}

const SCALARS: [&str; 12] = [
    "full_write_set",
    "want_deshred",
    "deshred_all",
    "max_account_bytes",
    "dir",
    "max_bytes",
    "max_secs",
    "min_free_bytes",
    "keys_file",
    "buffer_bytes",
    "segment_bytes",
    "stats_secs",
];

impl Settings {
    pub fn load(path: &Path) -> Result<Self, SettingsError> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| SettingsError::Read(path.to_path_buf(), error))?;
        Self::parse(&text)
    }

    /// Reads the file `keys_file` names, too.
    pub fn parse(text: &str) -> Result<Self, SettingsError> {
        let mut owners = KeyList::default();
        let mut accounts = KeyList::default();
        let mut scalars = BTreeMap::new();
        for (line, number) in text.lines().zip(1usize..) {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(SettingsError::Line(number))?;
            let (key, value) = (key.trim(), value.trim());
            match key {
                "owners" => owners.add("owners", value)?,
                "accounts" => accounts.add("accounts", value)?,
                _ => {
                    let Some(key) = SCALARS.into_iter().find(|known| *known == key) else {
                        return Err(SettingsError::Unknown(key.to_owned()));
                    };
                    if scalars.insert(key, value).is_some() {
                        return Err(SettingsError::Twice(key.to_owned()));
                    }
                }
            }
        }
        let owners = owners.at_most("owners", MAX_SUBSCRIBE_OWNER_PROGRAMS)?;
        let accounts = accounts.at_most("accounts", MAX_SUBSCRIBE_ACCOUNTS)?;
        let scalars = Scalars(scalars);
        let mut sub_flags = 0;
        if scalars.flag("full_write_set")? {
            sub_flags |= SUB_FULL_WRITE_SET;
        }
        if scalars.flag("want_deshred")? {
            sub_flags |= SUB_WANT_DESHRED;
        }
        if scalars.flag("deshred_all")? {
            if sub_flags & SUB_WANT_DESHRED == 0 {
                return Err(SettingsError::Value {
                    key: "deshred_all",
                    value: "1".to_string(),
                    takes: "want_deshred=1",
                });
            }
            sub_flags |= SUB_DESHRED_ALL;
        }
        if owners.is_empty() && accounts.is_empty() && sub_flags == 0 {
            return Err(SettingsError::Nothing);
        }
        let dir = scalars.path("dir").ok_or(SettingsError::Missing("dir"))?;
        let max_bytes = scalars.number("max_bytes", 1)?;
        let max_secs = scalars.number("max_secs", 1)?;
        if max_bytes.is_none() && max_secs.is_none() {
            return Err(SettingsError::Missing("max_bytes or max_secs"));
        }
        let min_free_bytes = scalars
            .number("min_free_bytes", 1)?
            .ok_or(SettingsError::Missing("min_free_bytes"))?;
        let max_account_bytes =
            scalars
                .number("max_account_bytes", 0)?
                .map_or(Ok(u32::MAX), |value| {
                    u32::try_from(value).map_err(|_| SettingsError::Value {
                        key: "max_account_bytes",
                        value: value.to_string(),
                        takes: "a number below 2^32",
                    })
                })?;
        let mut keys = KeyList::default();
        for key in &accounts {
            keys.push(*key);
        }
        if let Some(path) = scalars.path("keys_file") {
            read_keys(&path, &mut keys)?;
        }
        Ok(Self {
            owners,
            accounts,
            sub_flags,
            max_account_bytes,
            dir,
            max_bytes,
            max_secs,
            min_free_bytes,
            keys: keys.list,
            buffer_bytes: scalars
                .number("buffer_bytes", MIN_BUFFER_BYTES)?
                .unwrap_or(DEFAULT_BUFFER_BYTES),
            segment_bytes: scalars
                .number("segment_bytes", MIN_SEGMENT_BYTES)?
                .unwrap_or(DEFAULT_SEGMENT_BYTES),
            stats_secs: scalars
                .number("stats_secs", 0)?
                .unwrap_or(DEFAULT_STATS_SECS),
        })
    }
}

struct Scalars<'a>(BTreeMap<&'static str, &'a str>);

impl Scalars<'_> {
    fn flag(&self, key: &'static str) -> Result<bool, SettingsError> {
        match self.0.get(key) {
            None | Some(&"0") => Ok(false),
            Some(&"1") => Ok(true),
            Some(value) => Err(SettingsError::Value {
                key,
                value: (*value).to_owned(),
                takes: "0 or 1",
            }),
        }
    }

    fn path(&self, key: &'static str) -> Option<PathBuf> {
        self.0
            .get(key)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    }

    /// Decimal digits only, not below `min`.
    fn number(&self, key: &'static str, min: u64) -> Result<Option<u64>, SettingsError> {
        let Some(value) = self.0.get(key) else {
            return Ok(None);
        };
        value
            .parse::<u64>()
            .ok()
            .filter(|number| *number >= min && value.bytes().all(|byte| byte.is_ascii_digit()))
            .map(Some)
            .ok_or_else(|| SettingsError::Value {
                key,
                value: (*value).to_owned(),
                takes: match key {
                    "buffer_bytes" => "a number of at least 16 blocks (16842752)",
                    "segment_bytes" => "a number of at least 4 blocks (4210688)",
                    _ if min > 0 => "a decimal number above 0",
                    _ => "a decimal number",
                },
            })
    }
}

/// Keys in the order given, each once.
#[derive(Default)]
struct KeyList {
    list: Vec<Pubkey>,
    seen: BTreeSet<Pubkey>,
}

impl KeyList {
    fn push(&mut self, key: Pubkey) {
        if self.seen.insert(key) {
            self.list.push(key);
        }
    }

    fn add(&mut self, key: &'static str, value: &str) -> Result<(), SettingsError> {
        for item in value.split(',').filter(|_| !value.is_empty()) {
            let item = item.trim();
            self.push(parse_key(item).ok_or_else(|| SettingsError::Value {
                key,
                value: item.to_owned(),
                takes: "a key of 64 hexadecimal digits",
            })?);
        }
        Ok(())
    }

    fn at_most(self, key: &'static str, max: u32) -> Result<Vec<Pubkey>, SettingsError> {
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        if self.list.len() > max {
            return Err(SettingsError::TooMany(key, max));
        }
        Ok(self.list)
    }
}

fn read_keys(path: &Path, keys: &mut KeyList) -> Result<(), SettingsError> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| SettingsError::Read(path.to_path_buf(), error))?;
    for (line, number) in text.lines().zip(1usize..) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let key =
            parse_key(line).ok_or_else(|| SettingsError::KeysFile(path.to_path_buf(), number))?;
        keys.push(key);
    }
    if keys.list.len() > MAX_KEYS {
        return Err(SettingsError::TooMany("keys_file", MAX_KEYS));
    }
    Ok(())
}

/// 64 hexadecimal digits of either case.
fn parse_key(text: &str) -> Option<Pubkey> {
    let pairs: &[[u8; 2]; 32] = text.as_bytes().as_chunks::<2>().0.try_into().ok()?;
    if text.len() != 64 {
        return None;
    }
    let digit = |digit: u8| char::from(digit).to_digit(16);
    let mut key = [0u8; 32];
    for (out, [high, low]) in key.iter_mut().zip(pairs) {
        *out = u8::try_from(digit(*high)?.checked_mul(16)?.checked_add(digit(*low)?)?).ok()?;
    }
    Some(key)
}
