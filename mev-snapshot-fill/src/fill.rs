//! Answers the request of a module: picks the archives, reads them, and
//! writes the result (pool cache design, part D).

use {
    crate::{
        Error, Problem,
        archive::{Archive, FileId, Name},
        collect::{Account, Archives, Collected, KEY_BYTES, Options, Wanted, collect},
        key_text,
        pace::Pace,
        sums::Sums,
    },
    mev_pool_cache::fill::{
        self as files, ArchiveRead, End, Header, Mismatch, REQUEST_NAME, RESULT_NAME, Request,
        ResultWriter, Results, SLOT_HASHES, parse_slot_hashes, read_request,
    },
    std::{
        collections::HashMap,
        fmt, fs, io,
        path::{Path, PathBuf},
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    },
};

/// Why a request was not answered.
#[derive(Debug)]
pub enum Failure {
    /// The request, or the result, at this path.
    File(PathBuf, files::Error),
    Archive(Error),
    /// A directory that should hold archives cannot be read.
    Directory(PathBuf, io::Error),
    /// No archive there answers the request yet. Trying again later helps.
    NoneYet {
        least_slot: u64,
        newest: Option<u64>,
    },
    /// The archives given do not answer the request.
    Mismatch(Mismatch),
    /// The tool is to end, or the module now asks for something that these
    /// archives do not answer.
    Stopped,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(path, error) => write!(f, "{}: {error}", path.display()),
            Self::Archive(error) => write!(f, "{error}"),
            Self::Directory(path, error) => write!(f, "{}: {error}", path.display()),
            Self::NoneYet { least_slot, newest } => {
                write!(
                    f,
                    "no archives up to slot {least_slot} or later yet (newest: "
                )?;
                match newest {
                    Some(slot) => write!(f, "{slot})"),
                    None => write!(f, "none)"),
                }
            }
            Self::Stopped => write!(f, "the tool is to end, or the request has changed"),
            Self::Mismatch(mismatch) => write!(f, "the archives are not enough: {mismatch}"),
        }
    }
}

impl std::error::Error for Failure {}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        if matches!(error.problem, Problem::Ended) {
            return Self::Stopped;
        }
        Self::Archive(error)
    }
}

/// Where the archives are.
#[derive(Clone, Debug)]
pub enum Source {
    /// These files.
    Paths {
        full: Option<PathBuf>,
        incremental: Option<PathBuf>,
    },
    /// The best ones among the files of these directories.
    Directories(Vec<PathBuf>),
}

/// The archives among `names` that answer the request and reach the
/// highest slot: a full one, an incremental one and the full one of its
/// base, or an incremental one alone if the module has everything up to
/// its base. `fits` says whether a full and an incremental archive may be
/// taken together. `Err`: none, with the highest slot that can be read at
/// all.
pub fn choose(
    names: &[(PathBuf, Name)],
    request: &Request,
    fits: impl Fn(&Path, &Path) -> bool,
) -> Result<(Option<PathBuf>, Option<PathBuf>), Option<u64>> {
    let full_of = |slot, incremental: &Path| {
        names
            .iter()
            .find(|(path, name)| {
                name.base.is_none() && name.slot == slot && fits(path, incremental)
            })
            .map(|(path, _)| path.clone())
    };
    // Slot, then how much is to be read: the least of it wins.
    let best = names
        .iter()
        .filter_map(|(path, name)| match name.base {
            None => Some((name.slot, 1, Some(path.clone()), None)),
            Some(base) if request.has_through.is_some_and(|through| through >= base) => {
                Some((name.slot, 2, None, Some(path.clone())))
            }
            Some(base) => Some((name.slot, 0, Some(full_of(base, path)?), Some(path.clone()))),
        })
        .max_by_key(|(slot, less, ..)| (*slot, *less));
    match best {
        Some((slot, _, full, incremental)) if slot >= request.least_slot => Ok((full, incremental)),
        other => Err(other.map(|(slot, ..)| slot)),
    }
}

/// Files that are not taken as archives, and pairs that are not taken
/// together, as long as they do not change.
#[derive(Debug, Default)]
pub struct LeftOut {
    /// `None`: it could not be opened, and is left out as long as that is so.
    /// What was in the way may pass without a change of the file.
    files: HashMap<PathBuf, Option<FileId>>,
    /// A full and an incremental archive of different ledgers. Each may
    /// still fit another one.
    pairs: HashMap<(PathBuf, PathBuf), (FileId, FileId)>,
}

impl LeftOut {
    /// Returns `false` if another file of that name was left out before.
    pub fn add(&mut self, path: PathBuf, id: FileId) -> bool {
        // Those that are deleted would add up.
        self.files.retain(|path, _| path.exists());
        self.files.insert(path, Some(id)).is_none()
    }

    /// The same for a file that could not be opened. It is taken again as
    /// soon as it can be.
    pub fn add_unopened(&mut self, path: PathBuf) -> bool {
        self.files.retain(|path, _| path.exists());
        self.files.insert(path, None).is_none()
    }

    /// The same for a full and an incremental archive.
    pub fn add_pair(&mut self, full: (PathBuf, FileId), incremental: (PathBuf, FileId)) -> bool {
        self.pairs
            .retain(|(full, incremental), _| full.exists() && incremental.exists());
        self.pairs
            .insert((full.0, incremental.0), (full.1, incremental.1))
            .is_none()
    }

    fn has(&self, path: &Path, id: Option<FileId>) -> bool {
        self.files.get(path).is_some_and(|out| match out {
            Some(out) => Some(*out) == id,
            None => Archive::open(path).is_err_and(|error| matches!(error.problem, Problem::Io(_))),
        })
    }

    fn has_pair(&self, full: &Path, incremental: &Path) -> bool {
        self.pairs
            .get(&(full.to_path_buf(), incremental.to_path_buf()))
            .is_some_and(|(full_id, incremental_id)| {
                FileId::of(full).as_ref() == Some(full_id)
                    && FileId::of(incremental).as_ref() == Some(incremental_id)
            })
    }
}

/// The newest archive of the result at `result`, if that is the one of
/// `number` and the archive still is in one of the directories.
pub fn newest_of(result: &Path, number: u64, source: &Source) -> Option<(PathBuf, FileId)> {
    let Source::Directories(directories) = source else {
        // Files that the operator named are the operator's choice.
        return None;
    };
    let results = Results::open(result).ok()?;
    let header = results.header();
    let name = &header.archives.last()?.name;
    // It comes from a file: only a name, no path.
    Name::parse(Path::new(name)).ok()?;
    if header.number != number || name.contains('/') {
        return None;
    }
    directories.iter().find_map(|directory| {
        let path = directory.join(name);
        FileId::of(&path).map(|id| (path, id))
    })
}

/// Opens the archives for the request. All are open when this returns, so
/// the validator can delete them. One that `sums` names must have that sum.
/// None that is `left_out` is taken.
pub fn open(
    source: &Source,
    request: &Request,
    sums: &Sums,
    left_out: &LeftOut,
) -> Result<Archives, Failure> {
    let (full, incremental) = match source {
        Source::Paths { full, incremental } => (full.clone(), incremental.clone()),
        Source::Directories(directories) => {
            let mut names = Vec::new();
            for directory in directories {
                let failed = |error| Failure::Directory(directory.clone(), error);
                for entry in directory.read_dir().map_err(failed)? {
                    let path = entry.map_err(failed)?.path();
                    // Anything else has no final name: the validator's
                    // temporary files, a download that is not finished.
                    if let Ok(name) = Name::parse(&path)
                        && let Some(id) = FileId::of(&path)
                        && !left_out.has(&path, Some(id))
                    {
                        names.push((path, name));
                    }
                }
            }
            let fits = |full: &Path, incremental: &Path| !left_out.has_pair(full, incremental);
            choose(&names, request, fits).map_err(|newest| Failure::NoneYet {
                least_slot: request.least_slot,
                newest,
            })?
        }
    };
    let open = |path: Option<PathBuf>| match path.as_deref().map(Archive::open).transpose() {
        Err(Error {
            problem: Problem::Io(error),
            ..
        }) if error.kind() == io::ErrorKind::NotFound
            && matches!(source, Source::Directories(_)) =>
        {
            // Deleted between the two: a newer one is there or comes.
            Err(Failure::NoneYet {
                least_slot: request.least_slot,
                newest: None,
            })
        }
        other => other
            .map(|archive| {
                archive.map(|mut archive| {
                    let sum = sums.of(&archive);
                    archive.expect_sum(sum);
                    archive
                })
            })
            .map_err(Failure::Archive),
    };
    let archives = Archives::new(open(full)?, open(incremental)?)?;
    if archives
        .iter()
        .any(|archive| left_out.has(archive.path(), Some(archive.id())))
    {
        return Err(Failure::NoneYet {
            least_slot: request.least_slot,
            newest: None,
        });
    }
    Ok(archives)
}

/// What a header says before anything is read: as much as it takes to tell
/// whether the archives answer a request.
fn promise(archives: &Archives, request: &Request) -> Header {
    Header {
        number: request.number,
        shred_version: request.shred_version,
        filter: request.filter.clone(),
        slot: archives
            .iter()
            .last()
            .map_or(0, |newest| newest.name().slot),
        since: archives.iter().next().and_then(|oldest| oldest.name().base),
        bank_hash: [0; 32],
        slot_hashes: Vec::new(),
        hard_forks: Vec::new(),
        genesis_creation_time: 0,
        archives: Vec::new(),
    }
}

/// The header for what the archives hold, without the entries.
fn header(archives: &Archives, request: &Request, collected: &Collected) -> Option<Header> {
    let bank = &collected.scanned.last()?.bank;
    let slot_hashes = collected
        .accounts
        .get(&SLOT_HASHES)
        .and_then(|account| parse_slot_hashes(&account.data))?;
    Some(Header {
        bank_hash: bank.hash,
        slot_hashes,
        hard_forks: bank.hard_forks.clone(),
        genesis_creation_time: bank.genesis_creation_time,
        archives: archives
            .iter()
            .zip(&collected.scanned)
            .filter_map(|(archive, scanned)| {
                Some(ArchiveRead {
                    name: archive.path().file_name()?.to_str()?.to_owned(),
                    sum_matched: scanned.sum_matched,
                })
            })
            .collect(),
        ..promise(archives, request)
    })
}

/// What came of it.
#[derive(Debug)]
pub struct Answer {
    pub end: End,
    /// Without its accounts.
    pub collected: Collected,
}

/// Whether an archive was read without its sum, and `sums` has it.
pub fn lacks_sum(header: &Header, sums: &Sums) -> bool {
    header
        .archives
        .iter()
        .any(|read| !read.sum_matched && sums.get(&read.name).is_some())
}

/// Whether the file at `path` is a whole result that answers the request. A
/// result made without the sum of an archive does not do once `sums` has
/// that sum. `checked`: the file that was found whole before.
pub fn is_answered(
    path: &Path,
    request: &Request,
    sums: &Sums,
    checked: &mut Option<FileId>,
) -> bool {
    let Ok(results) = Results::open(path) else {
        return false;
    };
    let header = results.header();
    if header.answers(request).is_err() || lacks_sum(header, sums) {
        return false;
    }
    let id = FileId::of(path);
    if id.is_none() || (*checked != id && results.check().is_err()) {
        return false;
    }
    *checked = id;
    true
}

/// The bytes written between two times that freed memory is given back.
const TRIM_BYTES: usize = 64 << 20;

/// Takes the accounts in the order in which their data lies in memory, and
/// gives that memory back meanwhile. On tmpfs the result takes as much as it
/// grows, and the two together stay near the size of one. In the order of the
/// table hardly a page would be empty before the end.
fn write_entries(
    accounts: HashMap<[u8; 32], Account>,
    out: &mut ResultWriter,
    request: &Request,
    pace: &mut Pace,
) -> Result<Result<(), Failure>, files::Error> {
    let mut list: Vec<_> = accounts.into_iter().collect();
    list.sort_unstable_by_key(|(_, account)| account.data.as_ptr() as usize);
    let mut written = 0_usize;
    for (key, account) in list {
        if pace.is_ended() {
            return Ok(Err(Failure::Stopped));
        }
        // The sysvar was read for the header alone, unless the module asks
        // for it.
        if request
            .filter
            .terms
            .iter()
            .any(|term| term.passes(&account.owner, &account.data))
        {
            out.entry(
                &key,
                &account.owner,
                account.slot,
                account.lamports,
                &account.data,
            )?;
        }
        written = written.saturating_add(account.data.len());
        drop(account);
        if written >= TRIM_BYTES {
            written = 0;
            give_back();
        }
    }
    Ok(Ok(()))
}

/// Gives freed memory back to the system.
fn give_back() {
    #[cfg(target_env = "gnu")]
    // SAFETY: an integer argument; it only touches memory that is free.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Reads the archives and writes the result to `path`. An error leaves what
/// was there before.
pub fn answer(
    request: &Request,
    archives: &Archives,
    path: &Path,
    max_bytes: u64,
    pace: &mut Pace,
) -> Result<Answer, Failure> {
    let newest = archives.iter().last();
    // Before all of them is read.
    promise(archives, request)
        .answers(request)
        .map_err(Failure::Mismatch)?;
    let wanted = Wanted {
        filter: request.filter.clone(),
        keys: [SLOT_HASHES].into(),
    };
    let options = Options {
        // Beside what is asked for, the sysvar.
        max_bytes: max_bytes.saturating_add(KEY_BYTES).saturating_add(20_488),
        least_slot: request.least_slot,
    };
    let mut collected = collect(archives, &wanted, &options, pace)?;
    let header = header(archives, request, &collected).ok_or_else(|| {
        let problem = Problem::Damaged("no bank hashes of the last slots".to_owned());
        Failure::Archive(match newest {
            Some(newest) => newest.error(problem),
            None => Error {
                path: PathBuf::new(),
                problem,
            },
        })
    })?;
    // The bank hashes of the newest archive may reach back to its base.
    if let [base, _] = collected.scanned.as_slice()
        && let Some(unfit) = archives.unfit()
        && header
            .slot_hashes
            .iter()
            .any(|(slot, hash)| *slot == base.bank.slot && *hash != base.bank.hash)
    {
        return Err(unfit.into());
    }
    let accounts = std::mem::take(&mut collected.accounts);
    let failed = |error| Failure::File(path.to_path_buf(), error);
    let mut out = ResultWriter::new(path, &header).map_err(failed)?;
    write_entries(accounts, &mut out, request, pace).map_err(failed)??;
    if pace.is_ended() {
        return Err(Failure::Stopped);
    }
    let end = out.finish().map_err(failed)?;
    Ok(Answer { end, collected })
}

/// What one run of the tool needs beside the request and the archives.
pub struct Job<'a> {
    pub dir: &'a Path,
    pub sums: &'a Sums,
    pub bytes_per_second: Option<u64>,
    pub max_bytes: u64,
    /// Ends the work.
    pub stop: &'static AtomicBool,
    /// How often the request is looked at while the archives are read.
    pub look: Duration,
}

impl Job<'_> {
    /// Reads the archives and writes the result. Ends as soon as they can no
    /// longer answer what the module asks for. An S that moved within what
    /// they reach does not matter.
    pub fn run(
        &self,
        request: &Request,
        archives: &Archives,
        log: &mut dyn FnMut(String),
    ) -> Result<Answer, Failure> {
        for archive in archives.iter() {
            log(format!("reading {}", archive.path().display()));
            if self.sums.of(archive).is_none() {
                log(format!(
                    "warning: no SHA-256 given for {}: damage inside an account would not be \
                     noticed",
                    archive.path().display()
                ));
            }
        }
        let result_path = self.dir.join(RESULT_NAME);
        // On tmpfs an old result would take memory beside the new one. One
        // that still answers may be what the module is reading.
        if !is_answered(&result_path, request, &Sums::default(), &mut None) {
            let _ = fs::remove_file(&result_path);
        }
        let start = Instant::now();
        let stop = self.stop;
        let (request_path, promise) = (self.dir.join(REQUEST_NAME), promise(archives, request));
        let (look, mut looked) = (self.look, Instant::now());
        let mut pace = Pace::new(self.bytes_per_second).until(move || {
            if stop.load(Ordering::Relaxed) {
                return true;
            }
            if looked.elapsed() < look {
                return false;
            }
            looked = Instant::now();
            read_request(&request_path).map_or(true, |now| promise.answers(&now).is_err())
        });
        let answer = answer(request, archives, &result_path, self.max_bytes, &mut pace)?;
        // The module may have taken the request away since the last look. It
        // took a result away then only if one was there.
        let unwanted = match read_request(&self.dir.join(REQUEST_NAME)) {
            Ok(now) => now.number != request.number,
            Err(error) => matches!(error, files::Error::Missing),
        };
        if unwanted {
            let _ = fs::remove_file(&result_path);
            return Err(Failure::Stopped);
        }
        for scanned in &answer.collected.scanned {
            log(format!(
                "whole archive: slot={} bank_hash={} storages={} records={} file_bytes={} \
                 unpacked_bytes={} sha256={}",
                scanned.bank.slot,
                key_text(&scanned.bank.hash),
                scanned.storages,
                scanned.records,
                scanned.file_bytes,
                scanned.unpacked_bytes,
                if scanned.sum_matched {
                    "matched"
                } else {
                    "not-given"
                }
            ));
        }
        log(format!(
            "result written: number={} slot={} since={} entries={} data_bytes={} gone={} \
             replaced={} seconds={:.3}",
            request.number,
            answer.collected.slot,
            answer
                .collected
                .since
                .map_or_else(|| "-".to_owned(), |slot| slot.to_string()),
            answer.end.entries,
            answer.end.data_bytes,
            answer.collected.gone,
            answer.collected.replaced,
            start.elapsed().as_secs_f64()
        ));
        Ok(answer)
    }
}
