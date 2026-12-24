//! The tool that stays running: looks at the request of the module every
//! few seconds and answers it whenever there is something new to answer.
//!
//! No request can be missed this way, whoever of the two starts first and
//! whatever the module writes while an archive is read. While there is
//! nothing to do, the tool holds no archive and no table.
//!
//! # What is tried again, and when
//!
//! | What happened | Then |
//! | --- | --- |
//! | no archives that reach S | they are looked for at every look |
//! | an archive is cut off, damaged or of another sum | it is left out until its file changes, and the next best ones are taken |
//! | an archive cannot be opened | it is left out until it can be |
//! | a full and an incremental archive are of different ledgers | the two are not taken together until one of them changes; each still is with another one |
//! | the module says that a result was of another ledger | the newest archive of that result is left out |
//! | the module says that the result file was not whole | it is made again from the same archives; from the second time on only after [`Timing::wait`] |
//! | anything else, such as a full disk | again after [`Timing::wait`] |
//!
//! A request with another number that does not name the last result is of a
//! module that was started again, and speaks against no archive.

use {
    crate::{
        Error, Problem,
        archive::FileId,
        fill::{Failure, Job, LeftOut, Source, is_answered, lacks_sum, newest_of, open},
        sums::Sums,
    },
    mev_pool_cache::fill::{
        Error as FileError, REQUEST_NAME, RESULT_NAME, Request, Results, Why, read_request,
        remove_unfinished,
    },
    std::{
        path::{Path, PathBuf},
        sync::atomic::{AtomicBool, Ordering},
        thread::sleep,
        time::{Duration, Instant},
    },
};

/// How often things are done.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Between two looks at the request, also while an archive is read.
    pub look: Duration,
    /// Before the same thing is tried again after it failed for a reason
    /// that no other archive helps against.
    pub wait: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            look: Duration::from_secs(3),
            wait: Duration::from_secs(600),
        }
    }
}

/// The result made last.
struct Made {
    request: Request,
    /// The archive that gave its bank hashes.
    newest: Option<(PathBuf, FileId)>,
}

/// The tool that stays running.
pub struct Service {
    pub dir: PathBuf,
    pub source: Source,
    /// Read anew for every fill: an archive that is copied later brings its
    /// sum along.
    pub sha256: Option<PathBuf>,
    pub bytes_per_second: Option<u64>,
    pub max_bytes: u64,
    pub timing: Timing,
    /// Set from outside, it ends [`run`](Self::run) soon.
    pub stop: &'static AtomicBool,
    pub log: Box<dyn FnMut(String) + Send>,
    state: State,
}

#[derive(Default)]
struct State {
    left_out: LeftOut,
    shred_version: Option<u32>,
    made: Option<Made>,
    /// The number of the refused result that was dealt with.
    refused: Option<u64>,
    /// The result that was found whole.
    checked: Option<FileId>,
    /// How many results in a row were not whole when the module looked, or
    /// were gone.
    not_whole: u64,
    not_before: Option<Instant>,
    /// What was said last about a state that lasts.
    said: Option<String>,
}

impl Service {
    pub fn new(
        dir: PathBuf,
        source: Source,
        stop: &'static AtomicBool,
        log: Box<dyn FnMut(String) + Send>,
    ) -> Self {
        Self {
            dir,
            source,
            sha256: None,
            bytes_per_second: None,
            max_bytes: 8 << 30,
            timing: Timing::default(),
            stop,
            log,
            state: State::default(),
        }
    }

    /// Returns when [`stop`](Self::stop) is set.
    pub fn run(&mut self) {
        if let Err(error) = remove_unfinished(&self.dir.join(RESULT_NAME)) {
            self.say(format!("cannot clean up after an earlier run: {error}"));
        }
        while !self.stop.load(Ordering::Relaxed) {
            let until = Instant::now().checked_add(self.step());
            while !self.stop.load(Ordering::Relaxed)
                && let Some(left) =
                    until.and_then(|until| until.checked_duration_since(Instant::now()))
                && !left.is_zero()
            {
                sleep(left.min(Duration::from_millis(100)));
            }
        }
    }

    fn say(&mut self, line: String) {
        (self.log)(line);
    }

    /// Says what lasts once, as long as `key` stays the same.
    fn say_once(&mut self, key: String, line: String) {
        if self.state.said.as_ref() != Some(&key) {
            self.state.said = Some(key);
            self.say(line);
        }
    }

    fn wait_long(&mut self) {
        self.state.not_before = Instant::now().checked_add(self.timing.wait);
    }

    /// One look. Returns how long to wait before the next one.
    fn step(&mut self) -> Duration {
        let look = self.timing.look;
        let request = match read_request(&self.dir.join(REQUEST_NAME)) {
            Ok(request) => request,
            Err(FileError::Missing) => {
                // Nothing is asked for, or no longer.
                self.state.not_whole = 0;
                self.state.not_before = None;
                self.state.said = None;
                return look;
            }
            Err(error) => {
                let line = format!("cannot read the request: {error}");
                self.say_once(line.clone(), line);
                return look;
            }
        };
        if self.state.shred_version != Some(request.shred_version) {
            // What was of another ledger may be of this one.
            self.state.left_out = LeftOut::default();
            self.state.shred_version = Some(request.shred_version);
        }
        self.refused(&request);
        if self
            .state
            .not_before
            .is_some_and(|not_before| Instant::now() < not_before)
        {
            return look;
        }
        self.state.not_before = None;
        let sums = match self.sha256.as_deref().map(Sums::read).transpose() {
            Ok(sums) => sums.unwrap_or_default(),
            Err(error) => {
                let line = format!("cannot read the sums: {error}");
                self.say_once(line.clone(), line);
                return look;
            }
        };
        if self.is_answered(&request, &sums) {
            return look;
        }
        let archives = match open(&self.source, &request, &sums, &self.state.left_out) {
            Ok(archives) => archives,
            Err(failure) => return self.failed(&request, failure, &[]),
        };
        let job = Job {
            dir: &self.dir,
            sums: &sums,
            bytes_per_second: self.bytes_per_second,
            max_bytes: self.max_bytes,
            stop: self.stop,
            look,
        };
        match job.run(&request, &archives, &mut self.log) {
            Ok(_) => {
                self.state.made = Some(Made {
                    newest: archives
                        .iter()
                        .last()
                        .map(|archive| (archive.path().to_path_buf(), archive.id())),
                    request,
                });
                // The tool has read it back.
                self.state.checked = FileId::of(&self.dir.join(RESULT_NAME));
                self.state.said = None;
                look
            }
            Err(failure) => {
                let open: Vec<_> = archives
                    .iter()
                    .map(|archive| (archive.path().to_path_buf(), archive.id()))
                    .collect();
                self.failed(&request, failure, &open)
            }
        }
    }

    /// Whether there is nothing to do for the request.
    fn is_answered(&mut self, request: &Request, sums: &Sums) -> bool {
        let path = self.dir.join(RESULT_NAME);
        let made = self
            .state
            .made
            .as_ref()
            .is_some_and(|made| made.request == *request);
        if made && path.symlink_metadata().is_ok() {
            // Whether it is still whole the module says: otherwise both
            // would count the same fault.
            return !Results::open(&path).is_ok_and(|results| lacks_sum(results.header(), sums));
        }
        if is_answered(&path, request, sums, &mut self.state.checked) {
            return true;
        }
        if !made {
            return false;
        }
        self.state.made = None;
        self.not_whole("the result is gone, and the module asks for it".to_owned())
    }

    /// A result was not whole, or gone. It is made again from the same
    /// archives: at once the first time. Returns whether to wait.
    fn not_whole(&mut self, mut line: String) -> bool {
        self.state.not_whole = self.state.not_whole.saturating_add(1);
        let wait = self.state.not_whole > 1;
        if wait {
            self.wait_long();
            line = format!(
                "{line}, {} in a row: the next one is made in {} seconds. Who else writes to {}?",
                self.state.not_whole,
                self.timing.wait.as_secs(),
                self.dir.display()
            );
        }
        self.say(line);
        wait
    }

    /// Deals with what the request says of a result of before.
    fn refused(&mut self, request: &Request) {
        let Some(refused) = request
            .refused
            .filter(|refused| self.state.refused != Some(refused.number))
        else {
            return;
        };
        self.state.refused = Some(refused.number);
        let number = refused.number;
        let made = self
            .state
            .made
            .as_ref()
            .filter(|made| made.request.number == number);
        match refused.why {
            Why::Ledger => {
                self.state.not_whole = 0;
                let newest = match made {
                    Some(made) => made.newest.clone(),
                    // One that the tool made before it was started again.
                    None => newest_of(&self.dir.join(RESULT_NAME), number, &self.source),
                };
                if let Some((path, id)) = newest {
                    self.say(format!(
                        "the module refused result {number} ({}): {} is left out",
                        refused.why,
                        path.display()
                    ));
                    self.state.left_out.add(path, id);
                }
            }
            Why::Result if made.is_some() => {
                let line = format!("the module refused result {number} ({})", refused.why);
                self.not_whole(line);
            }
            // Not one that this process made. It makes one now.
            Why::Result => {}
        }
    }

    /// `open`: the files of the archives, if they were open.
    fn failed(
        &mut self,
        request: &Request,
        failure: Failure,
        open: &[(PathBuf, FileId)],
    ) -> Duration {
        let look = self.timing.look;
        let id_of = |path: &Path| {
            open.iter()
                .find(|(open, _)| open == path)
                .map(|(_, id)| *id)
                .or_else(|| FileId::of(path))
        };
        match failure {
            // The loop sees why.
            Failure::Stopped => return Duration::ZERO,
            Failure::NoneYet { .. } | Failure::Mismatch(_) => {
                let key = format!(
                    "{} {} {:?}",
                    request.number, request.least_slot, request.has_through
                );
                self.say_once(key, format!("{failure}. Waiting for another one"));
                return look;
            }
            Failure::Archive(Error { path, problem }) => {
                let id = id_of(&path);
                let line = format!("{}: {problem}", path.display());
                match (problem, id) {
                    // No fault of the archive.
                    (Problem::Limit { .. }, _) => self.say(line),
                    (Problem::Ledger { full }, Some(id)) if let Some(full_id) = id_of(&full) => {
                        self.say(format!(
                            "{line}. They are not taken together until one of them changes"
                        ));
                        if self.state.left_out.add_pair((full, full_id), (path, id)) {
                            return look;
                        }
                    }
                    (Problem::Io(_), _) if open.is_empty() => {
                        self.say(format!("{line}. It is left out until it can be opened"));
                        if self.state.left_out.add_unopened(path) {
                            return look;
                        }
                    }
                    (_, Some(id)) => {
                        self.say(format!("{line}. It is left out until the file changes"));
                        // A file that fails again after it has changed is
                        // still being written, under its final name.
                        if self.state.left_out.add(path, id) {
                            return look;
                        }
                    }
                    (_, None) => {
                        self.say(line);
                        return look;
                    }
                }
            }
            Failure::File(..) | Failure::Directory(..) => self.say(format!("{failure}")),
        }
        self.say(format!(
            "the next try is in {} seconds",
            self.timing.wait.as_secs()
        ));
        self.wait_long();
        look
    }
}
