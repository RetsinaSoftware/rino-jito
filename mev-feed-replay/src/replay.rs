//! The replay: a host of its own, and the records of the recording on its
//! rings.

use {
    crate::{
        ahead::{self, ReadAhead},
        answers::{Answers, Leniency, World},
        files::{Files, place},
        is_account_ring,
        model::{BankKey, Key, Model, Watch},
        order::{Item, What},
        scan::Scan,
        select::{Chosen, Recorded, choose},
    },
    mev_api::{
        layout::{
            FIRST_POOL_RING, LayoutConfig, Limits, MAX_ACCOUNT_BYTES_CAP, MAX_RECORD_BYTES_CAP,
            RING_EVENTS, RING_STANDALONE_STORES, RING_STATUS,
        },
        wire::{
            BankEvent, BankEventKind, DirectError, FeedItem, FeedRecord, KIND_ACCOUNT_WRITE,
            KIND_DESHRED_TX, KIND_DESHRED_WIRE_TX, KIND_TX_COMMIT, SubscribeView, WireError,
        },
    },
    mev_feed_file::{
        read::{Reader, Tail},
        start::Reading,
    },
    mev_host::{
        EventOutcome, Host, HostConfig, Publish, Publisher, StandaloneOutcome, monotonic_ns,
    },
    std::{
        collections::{BTreeSet, HashSet},
        io::{BufWriter, Write},
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering::Relaxed},
            mpsc::{Sender, channel},
        },
        thread::JoinHandle,
        time::{Duration, Instant},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// At the distances of the recording. Time is never held: a module
    /// that is too slow loses records, as it would with a validator.
    Original,
    /// As fast as the module takes them. A full pool ring is waited for,
    /// and time stands still while a request is being answered. The rings
    /// of the standalone stores and the bank events are not waited for: if
    /// one is full, the replay stops.
    Fast,
}

impl core::fmt::Display for Mode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Original => write!(f, "original distances, time is never held"),
            Self::Fast => write!(f, "fast, time is held while a request is open"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Options {
    /// Directory of the recording.
    pub dir: PathBuf,
    pub recording: u64,
    pub start: PathBuf,
    pub socket: PathBuf,
    pub mode: Mode,
    /// Bytes of each feed ring; at least what the longest record needs.
    pub ring_bytes: Option<u64>,
    pub leniency: Leniency,
    /// Table of the records' old and new sequence numbers.
    pub table: Option<PathBuf>,
    /// List of the keys a request could not be told about.
    pub unanswered: Option<PathBuf>,
    /// How long the module may still work after the last record.
    pub linger: Duration,
    /// Set from outside to end the replay.
    pub exit: Arc<AtomicBool>,
}

/// What was done. Its text is the last thing the program prints.
#[derive(Clone, Debug)]
pub struct Report {
    pub mode: Mode,
    pub start: BankKey,
    pub root: BankKey,
    /// Records published, and losses of the recording repeated.
    pub records: u64,
    pub lost_as_recorded: u64,
    /// Records the module lost here, because a ring was full.
    pub lost_here: u64,
    /// Losses of results, replies, and non-account rings (such as the
    /// dedicated deshred ring), which are not played.
    pub lost_not_played: u64,
    /// Records the module's subscription does not select.
    pub not_selected: u64,
    /// Recorded records that cannot be read.
    pub unreadable: u64,
    /// The furthest a record was behind its time.
    pub max_late_ns: u64,
    pub took: Duration,
    /// The same time in the recording.
    pub recorded: Duration,
    pub unanswered: BTreeSet<Key>,
    pub stale: u64,
    pub assumed_missing: u64,
    pub still_missing: u64,
    /// Why it ended before the end of the recording.
    pub stopped: Option<String>,
}

impl core::fmt::Display for Report {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        writeln!(f, "mode: {}", self.mode)?;
        writeln!(
            f,
            "from slot {} to root {}: {} records in {:.3} s, recorded in {:.3} s",
            self.start.0,
            self.root.0,
            self.records,
            self.took.as_secs_f64(),
            self.recorded.as_secs_f64()
        )?;
        writeln!(
            f,
            "losses: {} as recorded, {} here because a ring was full, {} of results and replies \
             not played",
            self.lost_as_recorded, self.lost_here, self.lost_not_played
        )?;
        if self.mode == Mode::Original {
            let late = Duration::from_nanos(self.max_late_ns);
            writeln!(f, "latest record: {:.3} ms late", late.as_secs_f64() * 1e3)?;
        }
        if self.not_selected > 0 {
            writeln!(f, "not selected by the module: {}", self.not_selected)?;
        }
        if self.unreadable > 0 {
            writeln!(
                f,
                "recorded records that cannot be read: {}",
                self.unreadable
            )?;
        }
        writeln!(
            f,
            "accounts without an answer: {}, answered as last known: {}, taken as missing: {}, \
             taken as still missing: {}",
            self.unanswered.len(),
            self.stale,
            self.assumed_missing,
            self.still_missing
        )?;
        match &self.stopped {
            None => write!(f, "ended: the recording is at its end"),
            Some(why) => write!(f, "STOPPED before the end: {why}"),
        }
    }
}

/// Between two looks at something that is waited for.
const LOOK: Duration = Duration::from_micros(20);
/// Below this a wait for a record's time is not given to the kernel.
const SPIN_NS: u64 = 60_000;
/// Smallest rings the replay makes. In the fast mode the rings are also
/// how far a module can be behind when it asks something.
const FAST_RING_BYTES: u64 = 1 << 20;

/// Everything that can be checked before a runner is there.
pub struct Prepared {
    options: Options,
    start: BankKey,
    recorded: Recorded,
    world: Arc<World>,
    host: Arc<Host>,
    reading: ReadAhead,
    pools: u32,
    /// Banks that do not descend from the start and are not played: those
    /// that were there before the recording, and those made before the
    /// first one that is played.
    foreign: HashSet<BankKey>,
    /// The first item that is played.
    first: Item,
    pub notes: Vec<String>,
}

/// The event of an item, if it is one of a bank.
fn event_of(item: &Item) -> Option<BankEvent> {
    let What::Record { kind, payload, .. } = &item.what else {
        return None;
    };
    match FeedRecord::parse(*kind, payload) {
        Ok(FeedItem::Known {
            record: FeedRecord::BankEvent(event),
            ..
        }) => Some(event),
        _ => None,
    }
}

impl Prepared {
    pub fn new(options: Options) -> Result<Self, String> {
        let scan = Scan::of(&options.dir, options.recording).map_err(|error| error.to_string())?;
        let mut notes = Vec::new();
        if let Some(Tail::Cut { bytes, .. } | Tail::NotSynced { bytes, .. }) = scan.tail {
            notes.push(format!(
                "the recording was cut off while it was written: its last {bytes} bytes are not \
                 played"
            ));
        }
        let mut start_file = Reading::open(&options.start).map_err(|error| error.to_string())?;
        let made_for = start_file.header().recording_id;
        if made_for != 0 && made_for != options.recording {
            return Err(format!(
                "the start file was made for recording {made_for:016x}, not for {:016x}",
                options.recording
            ));
        }
        let shreds = (start_file.header().shred_version, scan.header.shred_version);
        if shreds.0 != 0 && shreds.1 != 0 && shreds.0 != shreds.1 {
            return Err(format!(
                "the start file is of a cluster with shred version {}, the recording of {}",
                shreds.0, shreds.1
            ));
        }
        let start = scan.join(&start_file.bank())?;
        let subscription = SubscribeView::parse(&scan.header.subscription)
            .map_err(|error| format!("the recorded subscription: {error:?}"))?;
        let parent = scan
            .created
            .get(&start)
            .or_else(|| scan.before.get(&start))
            .copied()
            .unwrap_or_default();
        let mut model = Model::at(Watch::new(&subscription), start, parent);
        model.expect(&scan.losses);
        let mut files = Files::new(&options.dir, options.recording);
        files
            .load_start(&options.start, &mut start_file, |key, version, as_of| {
                model.give(key, version, as_of);
            })
            .map_err(|error| error.to_string())?;
        let world = Arc::new(World::new(model, files, options.leniency));

        let reader =
            Reader::open(&options.dir, options.recording).map_err(|error| error.to_string())?;
        let reading = ReadAhead::begin(reader, ahead::BYTES).map_err(|error| error.to_string())?;
        let mut foreign: HashSet<BankKey> = scan.before.keys().copied().collect();
        let first = loop {
            let Some(item) = reading.next()? else {
                return Err("the recording ends before its first bank".to_string());
            };
            let created =
                event_of(&item).filter(|event| event.kind() == Some(BankEventKind::Created));
            let Some(event) = created else {
                continue;
            };
            if (event.parent_slot, event.parent_bank_id) == start {
                break item;
            }
            // A fork beside the start or below it. Its records go on among
            // those that are played.
            if event.prefix.slot > start.0 {
                foreign.insert((event.prefix.slot, event.prefix.bank_id));
            }
        };
        let pools = scan
            .pool_top
            .saturating_sub(FIRST_POOL_RING)
            .saturating_add(1);
        let host = make_host(&options, &scan, pools)?;
        let answers = Answers(Arc::clone(&world));
        host.set_query_source(Some(Arc::new(answers.clone())));
        Ok(Self {
            start,
            recorded: Recorded::new(&subscription),
            world,
            host,
            reading,
            pools,
            foreign,
            first,
            notes,
            options,
        })
    }

    /// Waits for a runner, plays the recording to it and ends its session.
    /// `say` gets a line when something has happened.
    pub fn run(self, mut say: impl FnMut(&str)) -> Result<Report, String> {
        let host = Arc::clone(&self.host);
        host.start_service()
            .and_then(|()| host.start_query())
            .and_then(|()| host.start_accepting())
            .map_err(|error| format!("the socket: {error:?}"))?;
        say(&format!(
            "waiting for a runner at {}",
            self.options.socket.display()
        ));
        let result = self.play(&mut say);
        host.shutdown();
        result
    }

    fn play(self, say: &mut impl FnMut(&str)) -> Result<Report, String> {
        let Self {
            options,
            start,
            recorded,
            world,
            host,
            reading,
            pools,
            foreign,
            first,
            ..
        } = self;
        // The only thing the service thread writes to ring 3 is
        // SUBSCRIPTION_ACTIVE. The first bank has to come after it, or the
        // module takes that bank for one it has not seen all of.
        loop {
            let status = host.status();
            if status.sub_version.is_some() && status.totals.ring3_service_hold_count > 0 {
                break;
            }
            if options.exit.load(Relaxed) {
                return Err("ended before a module had subscribed".to_string());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        host.set_status_source(Some(Arc::new(Answers(Arc::clone(&world)))));
        let table = options.table.as_deref().map(Table::begin).transpose()?;
        say(&format!(
            "the module has subscribed; playing from slot {}, mode: {}",
            start.0, options.mode
        ));
        let report = Report {
            mode: options.mode,
            start,
            root: start,
            records: 0,
            lost_as_recorded: 0,
            lost_here: 0,
            lost_not_played: 0,
            not_selected: 0,
            unreadable: 0,
            max_late_ns: 0,
            took: Duration::ZERO,
            recorded: Duration::ZERO,
            unanswered: BTreeSet::new(),
            stale: 0,
            assumed_missing: 0,
            still_missing: 0,
            stopped: None,
        };
        let mut player = Player {
            publisher: host.publisher(),
            pools: (0..pools).map(|_| host.publisher()).collect(),
            host: Arc::clone(&host),
            options: &options,
            recorded: &recorded,
            same: None,
            world: &world,
            start,
            foreign,
            gone: HashSet::new(),
            commit_seq: 1,
            began_ns: monotonic_ns(),
            first_due: first.due,
            table: table.as_ref().map(|table| table.rows.clone()),
            report,
        };
        let stopped = player.play(first, &reading);
        player.report.stopped = stopped.err();
        // Whatever the module still asks is answered.
        let deadline = Instant::now().checked_add(options.linger);
        while player.report.stopped.is_none()
            && host.is_active()
            && !options.exit.load(Relaxed)
            && deadline.is_some_and(|deadline| Instant::now() < deadline)
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        let Player {
            mut report,
            table: rows,
            ..
        } = player;
        drop(rows);
        if let Some(table) = table {
            table.finish()?;
        }
        report.root = world.model().root().unwrap_or(start);
        report.unanswered = world.unanswered();
        report.stale = world.stale.load(Relaxed);
        report.assumed_missing = world.assumed_missing.load(Relaxed);
        report.still_missing = world.still_missing.load(Relaxed);
        if let Some(path) = &options.unanswered {
            write_keys(path, &report.unanswered)
                .map_err(|error| format!("{}: {error}", path.display()))?;
        }
        Ok(report)
    }
}

#[cfg(test)]
impl Prepared {
    /// Drives `Player::item` over recorded `What::Lost` items without a live
    /// runner, updating `world.model()` for recorded bank events and writes as
    /// `Player::record` does. Returns `(has_pool(check_ring), report)` and
    /// invokes `inspect` with the locked model at the end.
    pub(crate) fn replay_losses_for_test(
        self,
        check_ring: u32,
        inspect: impl FnOnce(&Model),
    ) -> Result<(bool, Report), String> {
        let Self {
            options,
            start,
            recorded,
            world,
            host,
            reading,
            pools,
            foreign,
            first,
            ..
        } = self;
        let report = Report {
            mode: options.mode,
            start,
            root: start,
            records: 0,
            lost_as_recorded: 0,
            lost_here: 0,
            lost_not_played: 0,
            not_selected: 0,
            unreadable: 0,
            max_late_ns: 0,
            took: Duration::ZERO,
            recorded: Duration::ZERO,
            unanswered: BTreeSet::new(),
            stale: 0,
            assumed_missing: 0,
            still_missing: 0,
            stopped: None,
        };
        let mut player = Player {
            publisher: host.publisher(),
            pools: (0..pools).map(|_| host.publisher()).collect(),
            host: Arc::clone(&host),
            options: &options,
            recorded: &recorded,
            same: None,
            world: &world,
            start,
            foreign,
            gone: HashSet::new(),
            commit_seq: 1,
            began_ns: monotonic_ns(),
            first_due: first.due,
            table: None,
            report,
        };
        let has_pool = player.pool(check_ring).is_ok();
        let mut next = Some(first);
        while let Some(item) = next {
            match &item.what {
                What::Lost { .. } => player.item(&item)?,
                What::Record {
                    kind,
                    payload,
                    location,
                } => {
                    player.world.model().pass(item.due);
                    if let Ok(FeedItem::Known { record, .. }) = FeedRecord::parse(*kind, payload) {
                        let prefix = record.prefix();
                        let bank = (prefix.slot, prefix.bank_id);
                        match &record {
                            FeedRecord::BankEvent(event) => {
                                let parent = (event.parent_slot, event.parent_bank_id);
                                if let Some(ev_kind) = event.kind() {
                                    if ev_kind == BankEventKind::Created && bank.0 > player.start.0
                                    {
                                        let mut model = player.world.model();
                                        if model.has(&parent) {
                                            model.event(event);
                                        } else if player.gone.contains(&parent) {
                                            player.gone.insert(bank);
                                        } else {
                                            player.foreign.insert(bank);
                                        }
                                    } else if player.place_of(bank)? == Place::Live {
                                        player.live_event(bank, ev_kind, event);
                                    }
                                }
                            }
                            FeedRecord::TxCommit(view) if player.place_of(bank)? == Place::Live => {
                                player.world.model().commit(view, place(payload, *location));
                            }
                            FeedRecord::AccountWrite(write)
                                if player.place_of(bank)? == Place::Live =>
                            {
                                player.world.model().standalone(
                                    bank,
                                    prefix.commit_seq,
                                    &write.write,
                                    place(payload, *location),
                                );
                            }
                            _ => {}
                        }
                    }
                }
                _ => {
                    player.world.model().pass(item.due);
                }
            }
            next = reading.next()?;
        }
        let model = player.world.model();
        inspect(&model);
        drop(model);
        Ok((has_pool, player.report))
    }
}

/// One key per line, in hexadecimal digits, as the recorder's key file.
pub fn write_keys(path: &Path, keys: &BTreeSet<Key>) -> std::io::Result<()> {
    let mut out = BufWriter::new(std::fs::File::create(path)?);
    for key in keys {
        for byte in key {
            write!(out, "{byte:02x}")?;
        }
        writeln!(out)?;
    }
    out.flush()
}

fn make_host(options: &Options, scan: &Scan, pools: u32) -> Result<Arc<Host>, String> {
    let mut config = HostConfig::new(options.socket.clone());
    // A ring takes records of up to a quarter of its size.
    let needed = (scan.max_payload as u64)
        .saturating_add(16)
        .saturating_mul(4)
        .max(4096)
        .next_power_of_two();
    let default = match options.mode {
        Mode::Original => LayoutConfig::default().feed_ring_bytes,
        Mode::Fast => FAST_RING_BYTES,
    };
    let ring_bytes = options.ring_bytes.unwrap_or(default);
    if options.ring_bytes.is_some() && ring_bytes < needed {
        return Err(format!(
            "the longest record needs rings of {needed} bytes, not {ring_bytes}"
        ));
    }
    config.layout = LayoutConfig {
        feed_ring_count: FIRST_POOL_RING.saturating_add(pools),
        feed_ring_bytes: ring_bytes.max(needed),
        ..LayoutConfig::default()
    };
    config.limits = Limits {
        max_account_bytes: MAX_ACCOUNT_BYTES_CAP,
        max_record_bytes: MAX_RECORD_BYTES_CAP,
        ..Limits::default()
    };
    config.validator_version = "replay".to_string();
    let identity = scan.header.identity;
    config.identity = Arc::new(move || identity);
    config.shred_version = u16::try_from(scan.header.shred_version).unwrap_or(0);
    config.exit = Some(Arc::clone(&options.exit));
    // One thread publishes everything, so it is in its taps all the time.
    config.timing.tap_share_ppm = 1_000_000;
    config.query.idle_poll_ns = 20_000;
    if options.mode == Mode::Fast {
        // The module asks at its own speed, not at that of the clock.
        config.query.requests_per_second = 0;
        config.query.read_bytes_per_second = 0;
    }
    Host::new(config).map_err(|error| format!("the rings: {error:?}"))
}

/// What a record's bank is to the replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// The root or a bank on top of it.
    Live,
    /// Was played and has been left behind by the root: its records still
    /// come, as they did then.
    Gone,
    /// Never played: at or below the start, or of another fork.
    Outside,
}

struct Player<'a> {
    host: Arc<Host>,
    /// Bank events and standalone stores.
    publisher: Publisher,
    /// One for each recorded pool ring, from the first on.
    pools: Vec<Publisher>,
    options: &'a Options,
    recorded: &'a Recorded,
    /// For which subscription, and whether it is the recorded one.
    same: Option<(u64, bool)>,
    world: &'a Arc<World>,
    start: BankKey,
    foreign: HashSet<BankKey>,
    gone: HashSet<BankKey>,
    /// The next `commit_seq` the host would give.
    commit_seq: u64,
    began_ns: u64,
    first_due: u64,
    table: Option<Sender<Row>>,
    report: Report,
}

const GONE: &str = "the runner's session has ended";

impl Player<'_> {
    fn play(&mut self, first: Item, reading: &ReadAhead) -> Result<(), String> {
        self.claim_rings()?;
        self.began_ns = monotonic_ns();
        let mut next = Some(first);
        while let Some(item) = next {
            self.wait_for(item.due)?;
            self.item(&item)?;
            // Only now does every write below the floor have its place in
            // the model, so only now may a reply say so.
            if let Some(floor) = item.floor {
                self.raise_commit_seq(floor)?;
            }
            self.report.took = Duration::from_nanos(monotonic_ns().saturating_sub(self.began_ns));
            self.report.recorded = Duration::from_nanos(item.due.saturating_sub(self.first_due));
            next = reading.next()?;
        }
        Ok(())
    }

    /// Gives every publisher its ring, in the order of the recording. The
    /// host gives out the lowest free one at a publisher's first offer; an
    /// offer that no ring could take is counted nowhere.
    fn claim_rings(&mut self) -> Result<(), String> {
        for (ring, publisher) in (FIRST_POOL_RING..).zip(&mut self.pools) {
            let outcome =
                publisher
                    .tap()
                    .ok_or(GONE)?
                    .publish(KIND_TX_COMMIT, usize::MAX, |_, _| None);
            if outcome != Publish::TooLarge || publisher.ring_id() != Some(ring) {
                return Err(format!("ring {ring} could not be had: {outcome:?}"));
            }
        }
        Ok(())
    }

    /// Until `due` in the mode's time.
    fn wait_for(&mut self, due: u64) -> Result<(), String> {
        if self.options.exit.load(Relaxed) {
            return Err("ended from outside".to_string());
        }
        match self.options.mode {
            Mode::Original => {
                let at = self
                    .began_ns
                    .saturating_add(due.saturating_sub(self.first_due));
                loop {
                    let now = monotonic_ns();
                    let Some(left) = at.checked_sub(now).filter(|left| *left > 0) else {
                        let late = now.saturating_sub(at);
                        self.report.max_late_ns = self.report.max_late_ns.max(late);
                        return Ok(());
                    };
                    if left > SPIN_NS {
                        if self.options.exit.load(Relaxed) || !self.host.is_active() {
                            return Err(GONE.to_string());
                        }
                        let rest = Duration::from_nanos(left.saturating_sub(SPIN_NS));
                        std::thread::sleep(rest.min(Duration::from_millis(100)));
                    } else {
                        std::hint::spin_loop();
                    }
                }
            }
            Mode::Fast => {
                while self.world.busy() {
                    if !self.host.is_active() {
                        return Err(GONE.to_string());
                    }
                    std::thread::sleep(LOOK);
                }
                Ok(())
            }
        }
    }

    /// Host and recording number their writes in the same order. The host
    /// is not above a write that is still to come, within the limits that
    /// [`Item::floor`] names.
    fn raise_commit_seq(&mut self, floor: u64) -> Result<(), String> {
        let more = floor.saturating_sub(self.commit_seq);
        if more > 0 {
            let tap = self.publisher.tap().ok_or(GONE)?;
            let first = tap.reserve_seq(more);
            self.commit_seq = first.saturating_add(more);
        }
        Ok(())
    }

    fn item(&mut self, item: &Item) -> Result<(), String> {
        self.world.model().pass(item.due);
        match &item.what {
            What::Mark(_) => Ok(()),
            What::LostOutsideRings { cause, .. } => Err(format!(
                "the validator lost records outside of its rings here (cause {cause}); a replay \
                 cannot repeat that"
            )),
            What::Lost { count, kind, since } => self.lost(item.ring, *count, *kind, *since),
            What::Record {
                kind,
                payload,
                location,
            } => {
                let Ok(parsed) = FeedRecord::parse(*kind, payload) else {
                    self.report.unreadable = self.report.unreadable.saturating_add(1);
                    return Ok(());
                };
                let FeedItem::Known { record, .. } = parsed else {
                    return Ok(());
                };
                self.record(item, *kind, payload, &record, *location)
            }
        }
    }

    fn lost(&mut self, ring: u32, count: u64, kind: u16, since: u64) -> Result<(), String> {
        if matches!(ring, RING_STATUS | RING_EVENTS) {
            return Err(format!(
                "{count} records of ring {ring} are missing in the recording here; a replay \
                 cannot repeat that"
            ));
        }
        // Non-account rings (inject results, replies, dedicated deshred ring)
        // and any ring above the recorded pool rings had no account writes.
        if !is_account_ring(ring, kind) || (ring >= FIRST_POOL_RING && self.pool(ring).is_err()) {
            self.report.lost_not_played = self.report.lost_not_played.saturating_add(count);
            return Ok(());
        }
        debug_assert!(is_account_ring(ring, kind));
        self.world.model().damage(since);
        for _ in 0..count {
            // A record that is taken back after its offer is a loss the
            // ring counts, like one that found no room.
            let outcome = if ring == RING_STANDALONE_STORES {
                self.standalone(&[], true)?
            } else {
                let publisher = self.pool(ring)?;
                let mut tap = publisher.tap().ok_or(GONE)?;
                tap.publish(KIND_TX_COMMIT, 16, |_, _| None)
            };
            if !matches!(outcome, Publish::Cancelled | Publish::RingFull) {
                return Err(failed(ring, outcome));
            }
        }
        self.report.lost_as_recorded = self.report.lost_as_recorded.saturating_add(count);
        Ok(())
    }

    fn pool(&mut self, ring: u32) -> Result<&mut Publisher, String> {
        ring.checked_sub(FIRST_POOL_RING)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| self.pools.get_mut(index))
            .ok_or_else(|| format!("ring {ring} is not a pool ring"))
    }

    fn record(
        &mut self,
        item: &Item,
        kind: u16,
        payload: &[u8],
        record: &FeedRecord<'_>,
        location: mev_feed_file::read::Location,
    ) -> Result<(), String> {
        let prefix = record.prefix();
        let bank = (prefix.slot, prefix.bank_id);
        match record {
            FeedRecord::BankEvent(event) => self.event(item, event),
            FeedRecord::BankStatus(status) => {
                if !self.foreign.contains(&bank) {
                    let mut status = *status;
                    status.root_slot = status.root_slot.max(self.start.0);
                    self.world.set_status(status);
                }
                Ok(())
            }
            // It names a slot and no bank.
            FeedRecord::DeshredTx(_) | FeedRecord::DeshredWireTx(_) if bank.0 <= self.start.0 => {
                Ok(())
            }
            FeedRecord::DeshredTx(_) | FeedRecord::DeshredWireTx(_) => {
                self.publish(item, kind, payload)
            }
            FeedRecord::TxCommit(view) => {
                let at = self.place_of(bank)?;
                if at == Place::Live {
                    self.world.model().commit(view, place(payload, location));
                }
                self.publish_if_played(at, item, kind, payload)
            }
            FeedRecord::AccountWrite(write) => {
                let at = self.place_of(bank)?;
                if at == Place::Live {
                    self.world.model().standalone(
                        bank,
                        prefix.commit_seq,
                        &write.write,
                        place(payload, location),
                    );
                }
                self.publish_if_played(at, item, kind, payload)
            }
            // Not for this module, but what it says holds here too.
            FeedRecord::QueryReply(view) if bank.0 >= self.start.0 => {
                self.world.model().reply(view, place(payload, location));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn place_of(&self, bank: BankKey) -> Result<Place, String> {
        if bank.0 <= self.start.0 || self.foreign.contains(&bank) {
            Ok(Place::Outside)
        } else if self.world.model().has(&bank) {
            Ok(Place::Live)
        } else if self.gone.contains(&bank) {
            Ok(Place::Gone)
        } else {
            Err(format!(
                "the recording has a record of slot {} (bank {}) but not the bank's creation",
                bank.0, bank.1
            ))
        }
    }

    fn publish_if_played(
        &mut self,
        at: Place,
        item: &Item,
        kind: u16,
        payload: &[u8],
    ) -> Result<(), String> {
        if at == Place::Outside {
            return Ok(());
        }
        self.publish(item, kind, payload)
    }

    fn event(&mut self, item: &Item, event: &BankEvent) -> Result<(), String> {
        let bank = (event.prefix.slot, event.prefix.bank_id);
        let parent = (event.parent_slot, event.parent_bank_id);
        let Some(kind) = event.kind() else {
            return Ok(());
        };
        if kind == BankEventKind::Created && bank.0 > self.start.0 {
            let mut model = self.world.model();
            if model.has(&parent) {
                model.event(event);
            } else if self.gone.contains(&parent) {
                self.gone.insert(bank);
            } else {
                self.foreign.insert(bank);
                return Ok(());
            }
        } else {
            match self.place_of(bank)? {
                Place::Outside => return Ok(()),
                Place::Gone => {}
                Place::Live => self.live_event(bank, kind, event),
            }
        }
        let outcome = self.publisher.bank_event(
            kind,
            bank.0,
            bank.1,
            event.parent_slot,
            event.parent_bank_id,
        );
        match outcome {
            EventOutcome::Published { seq } => {
                self.published(item, seq);
                Ok(())
            }
            EventOutcome::Inactive | EventOutcome::Stale => Err(GONE.to_string()),
            EventOutcome::RingFull => Err(format!(
                "ring {RING_EVENTS} is full: the module is too far behind for a replay to go on; \
                 larger rings (--ring-bytes) can help"
            )),
            EventOutcome::Contended | EventOutcome::Failed => {
                Err(format!("a bank event could not be published: {outcome:?}"))
            }
        }
    }

    fn live_event(&mut self, bank: BankKey, kind: BankEventKind, event: &BankEvent) {
        let mut model = self.world.model();
        let before: Vec<BankKey> = match kind {
            BankEventKind::Rooted | BankEventKind::Discarded => {
                model.banks().into_iter().map(|(key, _)| key).collect()
            }
            _ => Vec::new(),
        };
        model.event(event);
        for key in before {
            if !model.has(&key) {
                self.gone.insert(key);
            }
        }
        debug_assert!(kind != BankEventKind::Rooted || model.root() == Some(bank));
    }

    /// Publishes one record of a transaction or an account, as far as the
    /// module has subscribed to it.
    fn publish(&mut self, item: &Item, kind: u16, payload: &[u8]) -> Result<(), String> {
        let chosen = self.choose(kind, payload)?;
        let body = match &chosen {
            Chosen::AsRecorded => payload,
            Chosen::Instead(body) => body,
            Chosen::Skip => {
                self.report.not_selected = self.report.not_selected.saturating_add(1);
                return Ok(());
            }
        };
        let outcome = if kind == KIND_ACCOUNT_WRITE {
            self.standalone(body, false)?
        } else {
            debug_assert!(matches!(
                kind,
                KIND_TX_COMMIT | KIND_DESHRED_TX | KIND_DESHRED_WIRE_TX
            ));
            if self.options.mode == Mode::Fast {
                self.wait_for_room(item.ring, body.len())?;
            }
            let mut tap = self.pool(item.ring)?.tap().ok_or(GONE)?;
            tap.publish(kind, body.len(), |out, publish_ns| {
                out.get_mut(..8)?.copy_from_slice(&publish_ns.to_le_bytes());
                out.get_mut(8..)?.copy_from_slice(body.get(8..)?);
                Some(body.len())
            })
        };
        match outcome {
            Publish::Published { seq } => {
                self.published(item, seq);
                Ok(())
            }
            Publish::RingFull if self.options.mode == Mode::Original => {
                self.report.lost_here = self.report.lost_here.saturating_add(1);
                Ok(())
            }
            outcome => Err(failed(item.ring, outcome)),
        }
    }

    fn choose(&mut self, kind: u16, payload: &[u8]) -> Result<Chosen, String> {
        let tap = self.publisher.tap().ok_or(GONE)?;
        let filter = tap.filter();
        let version = filter.sub_version();
        let same = match self.same {
            Some((of, same)) if of == version => same,
            _ => {
                let same = self.recorded.same_as(filter)?;
                self.same = Some((version, same));
                same
            }
        };
        if same {
            return Ok(Chosen::AsRecorded);
        }
        choose(self.recorded, filter, kind, payload)
            .map_err(|error| format!("a record of kind {kind} cannot be made narrower: {error:?}"))
    }

    fn wait_for_room(&mut self, ring: u32, len: usize) -> Result<(), String> {
        loop {
            let room = self.pool(ring)?.tap().ok_or(GONE)?.has_room(len);
            // Nobody knows before the first record, which always fits.
            if room != Some(false) {
                return Ok(());
            }
            if self.options.exit.load(Relaxed) {
                return Err("ended from outside".to_string());
            }
            std::thread::sleep(LOOK);
        }
    }

    /// One record on ring 2, or with `lose` a loss there.
    fn standalone(&mut self, body: &[u8], lose: bool) -> Result<Publish, String> {
        let standalone = self.publisher.standalone().ok_or(GONE)?;
        let mut published = None;
        // The host takes a number of its own for it, which the floor allows
        // for; the record keeps the recorded one.
        let outcome = standalone.publish(1, |batch| {
            let len = if lose { 16 } else { body.len() };
            published = Some(batch.publish(KIND_ACCOUNT_WRITE, len, |out, publish_ns| {
                if lose {
                    return Err(DirectError::Wire(WireError::Count));
                }
                out.append(&publish_ns.to_le_bytes())
                    .and_then(|()| out.append(body.get(8..).unwrap_or(&[])))
                    .map_err(DirectError::Ring)
            }));
        });
        match (outcome, published) {
            (StandaloneOutcome::Locked { first_seq }, Some(published)) => {
                self.commit_seq = self.commit_seq.max(first_seq.saturating_add(1));
                Ok(published)
            }
            (StandaloneOutcome::Stale, _) => Err(GONE.to_string()),
            (outcome, _) => Err(format!(
                "an account write could not be published: {outcome:?}"
            )),
        }
    }

    fn published(&mut self, item: &Item, seq: u64) {
        self.report.records = self.report.records.saturating_add(1);
        if let (Some(table), What::Record { payload, .. }) = (&self.table, &item.what) {
            let recorded_ns = payload
                .first_chunk()
                .map_or(0, |bytes| u64::from_le_bytes(*bytes));
            // Its thread says itself if it could not write.
            let _ = table.send(Row {
                ring: item.ring,
                seq,
                recorded_seq: item.seq,
                recorded_ns,
            });
        }
    }
}

fn failed(ring: u32, outcome: Publish) -> String {
    match outcome {
        Publish::Stale => GONE.to_string(),
        Publish::RingFull => format!(
            "ring {ring} is full: the module is too far behind for the fast replay to go on; \
             larger rings (--ring-bytes) can help"
        ),
        outcome => format!("a record of ring {ring} could not be published: {outcome:?}"),
    }
}

struct Row {
    ring: u32,
    seq: u64,
    recorded_seq: u64,
    recorded_ns: u64,
}

/// The table of sequence numbers, written by a thread of its own so that a
/// slow disk does not delay a record.
struct Table {
    path: PathBuf,
    rows: Sender<Row>,
    thread: JoinHandle<std::io::Result<()>>,
}

impl Table {
    fn begin(path: &Path) -> Result<Self, String> {
        let named = |error: std::io::Error| format!("{}: {error}", path.display());
        let mut out = BufWriter::new(std::fs::File::create(path).map_err(named)?);
        let (rows, queue) = channel::<Row>();
        let thread = std::thread::Builder::new()
            .name("mevReplayTable".to_string())
            .spawn(move || {
                writeln!(out, "ring,seq,recorded_seq,recorded_publish_ns")?;
                for row in queue {
                    let Row {
                        ring,
                        seq,
                        recorded_seq,
                        recorded_ns,
                    } = row;
                    writeln!(out, "{ring},{seq},{recorded_seq},{recorded_ns}")?;
                }
                out.flush()
            })
            .map_err(named)?;
        Ok(Self {
            path: path.to_path_buf(),
            rows,
            thread,
        })
    }

    fn finish(self) -> Result<(), String> {
        drop(self.rows);
        match self.thread.join() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(format!("{}: {error}", self.path.display())),
            Err(_) => Err("the thread of the table has panicked".to_string()),
        }
    }
}
