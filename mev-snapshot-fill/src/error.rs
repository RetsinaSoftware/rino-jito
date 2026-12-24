//! Why an archive was not read. Any error means that nothing about
//! completeness may be said.

use std::{fmt, io, path::PathBuf};

/// What is wrong with an archive.
#[derive(Debug)]
pub enum Problem {
    /// The file name is not that of a finished snapshot archive. A
    /// temporary name, as the validator uses while it writes one, is none.
    Name,
    /// An archive in a compression this tool does not read.
    Compression(String),
    /// Not a regular file.
    NotAFile,
    /// The file does not begin as its name says.
    Foreign,
    /// An incremental archive that belongs to another full one.
    Base {
        full: u64,
        base: u64,
    },
    /// The full archive at `full` and this incremental one are of different
    /// ledgers. Which of the two is the wrong one cannot be told.
    Ledger {
        full: PathBuf,
    },
    /// An incremental where a full archive belongs, or the other way.
    Kind,
    /// The archive ends at a slot below the one asked for.
    BelowSlot {
        slot: u64,
        least: u64,
    },
    /// The file ends before the archive does.
    Truncated(&'static str),
    /// The content contradicts itself or the file name.
    Damaged(String),
    /// The SHA-256 of the file is not the one that was given for it.
    Sum {
        given: [u8; 32],
        found: [u8; 32],
    },
    /// The file changed while it was read.
    Changed,
    /// The caller ended it.
    Ended,
    /// What passes the filter is more than the limit allows.
    Limit {
        bytes: u64,
    },
    Io(io::Error),
}

/// A [`Problem`] and the archive that has it.
#[derive(Debug)]
pub struct Error {
    pub path: PathBuf,
    pub problem: Problem,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name => write!(
                f,
                "not the name of a finished snapshot archive (snapshot-SLOT-HASH.tar.zst or \
                 incremental-snapshot-BASE-SLOT-HASH.tar.zst; .tar.lz4 also)"
            ),
            Self::Compression(extension) => write!(
                f,
                "compression {extension:?} is not supported: only .tar.zst and .tar.lz4 are"
            ),
            Self::NotAFile => write!(f, "not a regular file"),
            Self::Foreign => write!(f, "the content is not of the compression the name states"),
            Self::Base { full, base } => write!(
                f,
                "this incremental archive has base slot {base}, the full archive is of slot {full}"
            ),
            Self::Ledger { full } => write!(
                f,
                "this incremental archive and the full one {} are of different ledgers",
                full.display()
            ),
            Self::Kind => write!(f, "a full archive was given as incremental or the reverse"),
            Self::BelowSlot { slot, least } => {
                write!(
                    f,
                    "the archive is of slot {slot}, at least {least} is needed"
                )
            }
            Self::Truncated(place) => write!(f, "truncated: the file ends {place}"),
            Self::Damaged(what) => write!(f, "damaged: {what}"),
            Self::Sum { given, found } => write!(
                f,
                "its SHA-256 is {}, {} was given",
                hex::encode(found),
                hex::encode(given)
            ),
            Self::Changed => write!(f, "the file changed while it was read"),
            Self::Ended => write!(f, "not read to its end"),
            Self::Limit { bytes } => write!(
                f,
                "the accounts that pass the filter need more than the limit of {bytes} bytes"
            ),
            Self::Io(error) => write!(f, "{error}"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.problem)
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Problem {
    /// Of a read inside the archive: a file that ends too early is
    /// truncated, and bytes the decompressor refuses are damage.
    fn from(error: io::Error) -> Self {
        if error.raw_os_error().is_some() {
            return Self::Io(error);
        }
        match error.kind() {
            io::ErrorKind::UnexpectedEof => Self::Truncated("inside its compressed data"),
            _ => Self::Damaged(error.to_string()),
        }
    }
}
