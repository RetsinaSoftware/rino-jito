//! The module's side of a fill (pool cache design, part D): asks for the
//! accounts of a snapshot archive, takes the result, and hands its entries
//! to the module in small batches.
//!
//! [`Intake`] keeps the order of the steps. Every read and write of a file
//! is done by a thread of its own, so that no callback of the module does
//! one. The module's callback calls [`Intake::poll`], which takes at most
//! one message from a bounded queue, and the module itself stores what it
//! gets: it stays the only writer of its cache file.
//!
//! # The steps
//!
//! 1. [`Intake::need`]: S is known, or has moved up. The thread writes the
//!    request.
//! 2. While [`Intake::is_waiting`], the module reads the sysvar
//!    [`SLOT_HASHES`](crate::fill::SLOT_HASHES) at its root when
//!    [`Intake::wants_slot_hashes`] says so ([`Intake::on_slot_hashes`]).
//! 3. The thread finds a result. It looks at its header, then reads it
//!    from the beginning to the end. One that does not answer the request
//!    is passed over.
//! 4. When the root has reached the slot of the result, its bank hashes are
//!    compared with those the module has read. At least one must be equal
//!    and none may differ.
//!
//!    A result that fails here, or that was not whole, is *refused*: the
//!    request is written anew, with the next number, and names the result
//!    and the reason. The tool then makes another one.
//! 5. The entries come: [`Step::Store`], then [`Step::Stored`] if the end of
//!    the file was reached again and was right.
//! 6. When the module has made its file complete it calls
//!    [`Intake::complete`], which takes both files away and ends the
//!    thread.
//!
//! Only [`Step::Stored`] says that the module has everything the archive
//! has, and only for the slot it names. [`Intake::need`] with an S above
//! that slot takes it back, and so does one without the L that a result of
//! an incremental archive alone was made for.
//!
//! A request that could not be written, or that somebody else took away, is
//! written again with the same number at the next look, as long as a result
//! is waited for.
//!
//! # Where a module calls it
//!
//! The calls, all from the module's callback (wired in `mev-placeholder-module`):
//!
//! | When | Call |
//! | --- | --- |
//! | the cache file is open under a stated shred version and has no L, or has the mark | [`Intake::start`] |
//! | the cache file is open and complete: it has L, and not the mark | [`Intake::start`], and [`Intake::complete`] at once: it takes away the request and the result that an earlier run left, which would keep the tool busy and take memory on tmpfs |
//! | the gap became incomplete later, for another reason | [`Intake::start`] |
//! | S is known after the activation, or has moved up | [`Intake::need`], with L only if the mark is clear |
//! | a new root, and [`Intake::wants_slot_hashes`] | a read of the sysvar by key |
//! | that read is here | [`Intake::on_slot_hashes`] |
//! | the end of every callback | [`Intake::poll`] |
//! | [`Step::Store`] | store each entry unless the file has the key from a slot that is not lower; keep it out of use until it was read by key at a root at or above the newest bank of now |
//! | [`Step::Stored`], no store was refused, and the provisional slot has reached its slot | store L, then clear the mark, then [`Intake::complete`] |
//!
//! A module that is started again asks anew, with the S of its new
//! subscription and a number of its own: a result made for the one before is
//! not taken.

use {
    crate::{
        Pubkey,
        fill::{
            End, Entry, Error, Filter, Header, Mismatch, Next, REQUEST_NAME, RESULT_NAME, Refused,
            Request, Results, Same, SlotHashKeeper, Why, write_request,
        },
    },
    std::{
        fmt,
        fs::{self, File},
        io::{self, Seek},
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc::{
                Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, channel, sync_channel,
            },
        },
        thread::{Builder, JoinHandle},
        time::{Duration, SystemTime, UNIX_EPOCH},
    },
};

/// The most entries of a batch.
pub const BATCH_ENTRIES: usize = 64;
/// A batch is closed once it holds this many bytes of data, so it holds
/// more only by its last account.
pub const BATCH_BYTES: usize = 64 << 10;
/// Messages the thread has ready at once.
pub const QUEUE: usize = 8;

/// Entries to store, in one piece of memory.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Batch {
    data: Vec<u8>,
    /// Key, owner, slot, and the end of the data.
    entries: Vec<(Pubkey, Pubkey, u64, usize)>,
}

impl Batch {
    fn push(&mut self, entry: &Entry) {
        self.data.extend_from_slice(&entry.data);
        self.entries
            .push((entry.key, entry.owner, entry.slot, self.data.len()));
    }

    fn is_full(&self) -> bool {
        self.entries.len() >= BATCH_ENTRIES || self.data.len() >= BATCH_BYTES
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Key, owner, slot and data of each entry.
    pub fn iter(&self) -> impl Iterator<Item = (&Pubkey, &Pubkey, u64, &[u8])> {
        let mut from = 0;
        self.entries.iter().map(move |(key, owner, slot, end)| {
            let data = self.data.get(from..*end).unwrap_or_default();
            from = *end;
            (key, owner, *slot, data)
        })
    }
}

/// What [`Intake::poll`] has for the module.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing now.
    Idle,
    /// Store these entries by the rule that a newer one stays.
    Store(Batch),
    /// Every entry of the archives up to `slot` has been given out.
    Stored { slot: u64, end: End },
    /// A line for the log: a request was written, a result was found or
    /// refused.
    Log(String),
}

/// What the module tells the thread.
enum Order {
    Ask(Request),
    /// The same for a request that only says that a result was refused: the
    /// one found under this number, or one the thread itself found wrong.
    Refuse(Request, Option<u64>),
    /// Give out the entries of the result found under this number.
    Take(u64),
    /// The fill is done: take the files away.
    Remove,
}

/// What the thread tells the module.
enum News {
    Log(String),
    /// The result is not whole or not ours, with a line about it. Under the
    /// request of this number.
    Unreadable(u64, String),
    /// A whole result that answers the request of the first number. The
    /// second one is its own.
    Found(u64, u64, Box<Header>),
    Batch(Batch),
    Whole(End),
    /// It was whole before and is not now.
    Broken(Error),
}

#[derive(Debug)]
enum State {
    /// For a result.
    Waiting,
    /// For the root to reach its slot.
    Comparing(u64, Box<Header>),
    /// Entries are coming. `false`: they no longer reach S.
    Storing(Box<Header>, bool),
    Stored(Box<Header>),
    Done,
}

/// The module's side of a fill. See the [module docs](self).
pub struct Intake {
    request: Option<Request>,
    /// Counts the requests, to tell a result found under an older one.
    asked: u64,
    /// The number of the next request, and what it says was refused.
    number: u64,
    refused: Option<Refused>,
    filter: Filter,
    shred_version: u32,
    keeper: SlotHashKeeper,
    state: State,
    orders: Sender<Order>,
    /// Taken by `drop`, which ends a thread that waits for room.
    news: Option<Receiver<News>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Intake {
    /// Starts the thread for the files in `directory`, at which it looks
    /// every `period`. `shred_version` is the one the validator stated:
    /// without one no file becomes complete, and there is nothing to fill.
    pub fn start(
        directory: &Path,
        filter: Filter,
        shred_version: u32,
        period: Duration,
    ) -> io::Result<Self> {
        let (orders, from_module) = channel();
        let (to_module, news) = sync_channel(QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let worker = Worker {
            request_path: directory.join(REQUEST_NAME),
            result_path: directory.join(RESULT_NAME),
            request: None,
            asked: 0,
            looks: false,
            unwritten: false,
            seen: None,
            refused: None,
            found: None,
            number: 0,
            orders: from_module,
            news: to_module,
            stop: Arc::clone(&stop),
        };
        let thread = Builder::new()
            .name("mev-ph-fill".to_owned())
            .spawn(move || worker.run(period))?;
        Ok(Self {
            request: None,
            asked: 0,
            number: first_number(),
            refused: None,
            filter,
            shred_version,
            keeper: SlotHashKeeper::default(),
            state: State::Waiting,
            orders,
            news: Some(news),
            stop,
            thread: Some(thread),
        })
    }

    fn order(&self, order: Order) {
        // A thread that is gone shows in `poll`.
        let _ = self.orders.send(order);
    }

    /// The archives must reach `least_slot` (S). `has_through`: the module
    /// has everything up to this slot; see [`Request::has_through`].
    /// Nothing happens if neither has changed.
    pub fn need(&mut self, least_slot: u64, has_through: Option<u64>) {
        let request = Request {
            number: self.number,
            refused: self.refused,
            shred_version: self.shred_version,
            least_slot,
            has_through,
            filter: self.filter.clone(),
        };
        if matches!(self.state, State::Done) || self.request.as_ref() == Some(&request) {
            return;
        }
        match &mut self.state {
            // The thread judges the file again by the new request.
            State::Comparing(..) => self.state = State::Waiting,
            State::Storing(header, good) => *good = *good && header.answers(&request).is_ok(),
            // Below S, or it has only what changed after a slot up to which
            // the module no longer has everything.
            State::Stored(header) if header.answers(&request).is_err() => {
                self.state = State::Waiting;
            }
            _ => {}
        }
        self.request = Some(request.clone());
        self.asked = self.asked.saturating_add(1);
        self.order(Order::Ask(request));
    }

    /// Asks for another result and says what was wrong with this one.
    fn refuse(&mut self, why: Why, found: Option<u64>) {
        let Some(request) = &mut self.request else {
            return;
        };
        self.refused = Some(Refused {
            number: self.number,
            why,
        });
        self.number = self.number.saturating_add(1);
        request.number = self.number;
        request.refused = self.refused;
        let request = request.clone();
        self.asked = self.asked.saturating_add(1);
        self.order(Order::Refuse(request, found));
    }

    /// The number of the request: a result must have it.
    pub fn number(&self) -> u64 {
        self.number
    }

    /// No result has been accepted yet.
    pub fn is_waiting(&self) -> bool {
        matches!(self.state, State::Waiting | State::Comparing(..))
    }

    /// Whether the module should read the sysvar at its root now. From the
    /// activation of its subscription on, also before S is known: an
    /// archive that only just reaches S has no bank hash that is newer.
    pub fn wants_slot_hashes(&self, root_slot: u64) -> bool {
        self.is_waiting() && self.keeper.is_due(root_slot)
    }

    /// The sysvar's data as read at the root of `root_slot`. Returns
    /// whether it was one.
    pub fn on_slot_hashes(&mut self, root_slot: u64, data: &[u8]) -> bool {
        self.keeper.keep(root_slot, data)
    }

    pub fn keeper(&self) -> &SlotHashKeeper {
        &self.keeper
    }

    /// The slot up to which every entry of the archives has been given out.
    pub fn stored(&self) -> Option<u64> {
        match &self.state {
            State::Stored(header) => Some(header.slot),
            _ => None,
        }
    }

    /// Whether [`Intake::complete`] was called or the worker ended.
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// The module has made its file complete, or withdraws its request
    /// (for instance after [`crate::start::Incomplete::NotKept`]).
    pub fn complete(&mut self) {
        if !matches!(self.state, State::Done) {
            self.state = State::Done;
            self.order(Order::Remove);
            self.stop.store(true, Ordering::Relaxed);
            // Ends a wait for room in `give` and stops a scan in `read`;
            // `Worker::run` still sees `Order::Remove` and removes the files.
            drop(self.news.take());
        }
    }

    /// At most one step. Never waits and does no I/O.
    pub fn poll(&mut self, root_slot: u64) -> Step {
        if matches!(self.state, State::Done) {
            return Step::Idle;
        }
        if let State::Comparing(number, header) = &self.state {
            let (number, slot) = (*number, header.slot);
            let refused = match self.keeper.compare(header, root_slot) {
                Same::Wait => None,
                Same::Yes => {
                    self.order(Order::Take(number));
                    let State::Comparing(_, header) =
                        std::mem::replace(&mut self.state, State::Waiting)
                    else {
                        return Step::Idle;
                    };
                    self.state = State::Storing(header, true);
                    return Step::Log(format!("fill: result of slot {slot} accepted"));
                }
                Same::No { slot: differs } => Some(format!(
                    "it is of another ledger: the bank hash of slot {differs} differs"
                )),
                Same::Unknown => Some(
                    "its ledger cannot be told: no slot is both among its bank hashes and among \
                     those this module has read"
                        .to_owned(),
                ),
            };
            if let Some(why) = refused {
                self.state = State::Waiting;
                self.refuse(Why::Ledger, Some(number));
                return Step::Log(format!("fill: result of slot {slot} refused: {why}"));
            }
        }
        let news = match self.news.as_ref().map(Receiver::try_recv) {
            Some(Ok(news)) => news,
            Some(Err(TryRecvError::Empty)) => return Step::Idle,
            Some(Err(TryRecvError::Disconnected)) | None => {
                self.state = State::Done;
                return Step::Log("fill: the thread that reads results has ended".to_owned());
            }
        };
        match news {
            News::Log(line) => Step::Log(line),
            News::Unreadable(number, line) => {
                if number == self.number && self.is_waiting() {
                    self.state = State::Waiting;
                    self.refuse(Why::Result, None);
                }
                Step::Log(line)
            }
            News::Found(asked, number, header) => {
                // One found under an older request: the thread looks at the
                // file again when it gets the newer one. One found after
                // another takes its place: the file was replaced.
                if asked == self.asked && self.is_waiting() {
                    let names: Vec<_> = header
                        .archives
                        .iter()
                        .map(|read| read.name.as_str())
                        .collect();
                    let line = format!(
                        "fill: whole result of slot {} found ({})",
                        header.slot,
                        names.join(", ")
                    );
                    self.state = State::Comparing(number, header);
                    return Step::Log(line);
                }
                Step::Idle
            }
            News::Batch(batch) => Step::Store(batch),
            News::Whole(end) => match std::mem::replace(&mut self.state, State::Waiting) {
                State::Storing(header, true) => {
                    let slot = header.slot;
                    self.state = State::Stored(header);
                    Step::Stored { slot, end }
                }
                // The entries stay: they were accounts of this ledger. They
                // only do not make the set whole.
                State::Storing(header, false) => Step::Log(format!(
                    "fill: result of slot {} no longer reaches the slot needed",
                    header.slot
                )),
                other => {
                    self.state = other;
                    Step::Idle
                }
            },
            News::Broken(error) => {
                if matches!(self.state, State::Storing(..)) {
                    self.state = State::Waiting;
                    // Missing: another file came in its place, at which the
                    // thread looks now.
                    if !matches!(error, Error::Missing) {
                        self.refuse(Why::Result, None);
                    }
                }
                Step::Log(format!("fill: result changed while it was read: {error}"))
            }
        }
    }
}

impl Drop for Intake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Ends a wait for room in the queue, and one for an order.
        drop(self.news.take());
        self.orders = channel().0;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The time in nanoseconds: above every number of a module that ran before.
fn first_number() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_nanos()).ok())
        .unwrap_or(1)
}

fn is_missing(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

/// Which file a path named: device, inode, length, time of change.
type Seen = (u64, u64, u64, i64, i64);

struct Worker {
    request_path: PathBuf,
    result_path: PathBuf,
    request: Option<Request>,
    asked: u64,
    /// Not between the last entry of a result and the next request.
    looks: bool,
    /// The last write of the request failed.
    unwritten: bool,
    /// The file looked at last.
    seen: Option<Seen>,
    /// The file refused last. Not looked at again, whatever the request.
    refused: Option<Seen>,
    /// A whole result, still open, and its number.
    found: Option<(u64, File, Seen)>,
    /// The number given last.
    number: u64,
    orders: Receiver<Order>,
    news: SyncSender<News>,
    stop: Arc<AtomicBool>,
}

/// The module is gone.
struct Stopped;

/// Why a result is not taken.
enum Unfit {
    /// It is whole, or may be, and not for this request.
    Mismatch(Mismatch),
    Unreadable(Error),
}

impl From<Error> for Unfit {
    fn from(error: Error) -> Self {
        Self::Unreadable(error)
    }
}

impl fmt::Display for Unfit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch(mismatch) => write!(f, "{mismatch}"),
            Self::Unreadable(error) => write!(f, "{error}"),
        }
    }
}

impl Worker {
    fn remove_files(&self) {
        for path in [&self.request_path, &self.result_path] {
            let _ = fs::remove_file(path);
        }
    }

    fn run(mut self, period: Duration) {
        loop {
            let order = match self.orders.recv_timeout(period) {
                Ok(order) => Some(order),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let done = matches!(order, Some(Order::Remove));
            if self.step(order).is_err() || done {
                if !done {
                    while let Ok(pending) = self.orders.try_recv() {
                        if matches!(pending, Order::Remove) {
                            self.remove_files();
                            break;
                        }
                    }
                }
                return;
            }
        }
    }

    fn tell(&self, news: News) -> Result<(), Stopped> {
        self.news.send(news).map_err(|_| Stopped)
    }

    fn step(&mut self, order: Option<Order>) -> Result<(), Stopped> {
        match order {
            Some(Order::Refuse(request, found)) => {
                if let Some((_, _, seen)) = self
                    .found
                    .take()
                    .filter(|(number, ..)| Some(*number) == found)
                {
                    self.refused = Some(seen);
                }
                self.ask(request)
            }
            Some(Order::Ask(request)) => self.ask(request),
            Some(Order::Take(number)) => self.give(number),
            Some(Order::Remove) => {
                self.remove_files();
                Ok(())
            }
            None => self.look(),
        }
    }

    fn ask(&mut self, request: Request) -> Result<(), Stopped> {
        self.write(&request)?;
        self.request = Some(request);
        self.asked = self.asked.saturating_add(1);
        // Judge the file that is there by the new request.
        self.looks = true;
        self.seen = None;
        self.found = None;
        self.look()
    }

    /// Writes the request. That it failed is said once, and the next looks
    /// try again.
    fn write(&mut self, request: &Request) -> Result<(), Stopped> {
        let line = match write_request(&self.request_path, request) {
            Ok(()) => {
                self.unwritten = false;
                format!(
                    "fill: request written to {}: archives up to slot {} or later, {}",
                    self.request_path.display(),
                    request.least_slot,
                    request.has_through.map_or_else(
                        || "a full one among them".to_owned(),
                        |slot| format!("everything up to slot {slot} is here"),
                    )
                )
            }
            Err(_) if self.unwritten => return Ok(()),
            Err(error) => {
                self.unwritten = true;
                format!(
                    "fill: cannot write the request {}, trying again until it is there: {error}",
                    self.request_path.display()
                )
            }
        };
        self.tell(News::Log(line))
    }

    /// Looks whether there is a result that was not looked at yet.
    fn look(&mut self) -> Result<(), Stopped> {
        let Some(request) = self.request.clone().filter(|_| self.looks) else {
            return Ok(());
        };
        if self.unwritten || is_missing(&self.request_path) {
            self.write(&request)?;
        }
        let Ok(stat) = fs::symlink_metadata(&self.result_path) else {
            return Ok(());
        };
        let seen = (
            stat.dev(),
            stat.ino(),
            stat.len(),
            stat.mtime(),
            stat.mtime_nsec(),
        );
        if self.seen == Some(seen) {
            return Ok(());
        }
        self.seen = Some(seen);
        if self.refused == Some(seen) {
            return Ok(());
        }
        self.found = None;
        let number = request.number;
        match self.read(&request) {
            Ok(Some((file, header))) => {
                self.number = self.number.saturating_add(1);
                self.found = Some((self.number, file, seen));
                self.tell(News::Found(self.asked, self.number, header))
            }
            Ok(None) => Err(Stopped),
            Err(why) => {
                let line = format!("fill: {} refused: {why}", self.result_path.display());
                let news = match why {
                    Unfit::Mismatch(_) => News::Log(line),
                    Unfit::Unreadable(_) => {
                        self.refused = Some(seen);
                        News::Unreadable(number, line)
                    }
                };
                self.tell(news)
            }
        }
    }

    /// Reads the result once from beginning to end. `None`: stopped.
    fn read(&self, request: &Request) -> Result<Option<(File, Box<Header>)>, Unfit> {
        let file = crate::fill::open(&self.result_path)?;
        let again = file.try_clone().map_err(Error::Io)?;
        let mut results = Results::from_file(file)?;
        let header = Box::new(results.header().clone());
        header.answers(request).map_err(Unfit::Mismatch)?;
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Ok(None);
            }
            match results.next()? {
                Next::Entry(_) => {}
                Next::End(_) => return Ok(Some((again, header))),
            }
        }
    }

    /// Gives out the entries of the result found under `number`.
    fn give(&mut self, number: u64) -> Result<(), Stopped> {
        let Some((_, mut file, seen)) = self.found.take().filter(|(found, ..)| *found == number)
        else {
            // Another file came in its place before the module accepted
            // it. Look at that one anew.
            self.seen = None;
            return self.tell(News::Broken(Error::Missing));
        };
        let results = file
            .rewind()
            .map_err(Error::Io)
            .and_then(|()| Results::from_file(file));
        let mut results = match results {
            Ok(results) => results,
            Err(error) => {
                self.refused = Some(seen);
                return self.tell(News::Broken(error));
            }
        };
        let mut batch = Batch::default();
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Err(Stopped);
            }
            match results.next() {
                Ok(Next::Entry(entry)) => {
                    batch.push(&entry);
                    if batch.is_full() {
                        self.tell(News::Batch(std::mem::take(&mut batch)))?;
                    }
                }
                Ok(Next::End(end)) => {
                    if !batch.is_empty() {
                        self.tell(News::Batch(batch))?;
                    }
                    self.looks = false;
                    return self.tell(News::Whole(end));
                }
                Err(error) => {
                    self.refused = Some(seen);
                    return self.tell(News::Broken(error));
                }
            }
        }
    }
}
