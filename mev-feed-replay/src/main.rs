//! The program. See the crate's documentation and `docs/mev/OPERATOR.md`.
#![cfg_attr(
    not(all(target_os = "linux", target_env = "gnu")),
    allow(dead_code, unused_imports)
)]

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod program {
    use {
        mev_feed_file::read::{Reader, Tail, recordings},
        mev_feed_replay::{
            answers::Leniency,
            make::from_recording,
            replay::{Mode, Options, Prepared, write_keys},
            rings::{INACCURACIES, Rings},
        },
        std::{
            collections::HashMap,
            path::{Path, PathBuf},
            sync::{Arc, atomic::AtomicBool},
            time::Duration,
        },
    };

    const USAGE: &str = "usage:
  mev-feed-replay list --recording DIR
      the recordings in DIR
  mev-feed-replay rings --recording DIR [--id ID]
      per ring: records, bytes, losses by cause, gaps of the recorder and the highest fill in
      bytes; then how many commit_seq are missing that no loss accounts for
  mev-feed-replay start-file --recording DIR [--id ID] [--from-slot SLOT] --out FILE
                             [--unknown FILE]
      makes the start file of the first root at or above SLOT from which a replay can begin
  mev-feed-replay play --recording DIR [--id ID] --start FILE --socket PATH
                       --mode original|fast [--ring-bytes BYTES] [--linger-ms MS]
                       [--allow-stale] [--missing-stays-missing] [--unknown-as-missing]
                       [--table FILE] [--unanswered FILE]
      waits for one mev-runner at PATH and plays the recording to its module

exit status: 0 done, 1 could not be done, 2 wrong arguments, 3 a replay that had to stop early";

    /// The inaccuracies belong to `rings`.
    fn usage() -> String {
        format!("{USAGE}\n\nrings: {INACCURACIES}")
    }

    pub enum End {
        Done,
        Failed(String),
        Usage(String),
        StoppedEarly,
    }

    struct Args {
        values: HashMap<String, String>,
        flags: Vec<String>,
    }

    impl Args {
        /// `--name value` for `named`, `--name` alone for `alone`, each at
        /// most once.
        fn parse(
            args: impl Iterator<Item = String>,
            named: &[&str],
            alone: &[&str],
        ) -> Result<Self, String> {
            let mut parsed = Self {
                values: HashMap::new(),
                flags: Vec::new(),
            };
            let mut args = args;
            while let Some(arg) = args.next() {
                let name = arg.strip_prefix("--").unwrap_or("").to_string();
                if named.contains(&name.as_str()) {
                    let value = args.next().ok_or(format!("{arg} needs a value"))?;
                    if parsed.values.insert(name, value).is_some() {
                        return Err(format!("{arg} is given twice"));
                    }
                } else if alone.contains(&name.as_str()) {
                    parsed.flags.push(name);
                } else {
                    return Err(format!("unknown argument {arg}"));
                }
            }
            Ok(parsed)
        }

        fn needed(&self, name: &str) -> Result<&str, String> {
            self.values
                .get(name)
                .map(String::as_str)
                .ok_or(format!("--{name} is needed"))
        }

        fn path(&self, name: &str) -> Option<PathBuf> {
            self.values.get(name).map(PathBuf::from)
        }

        fn number(&self, name: &str) -> Result<Option<u64>, String> {
            self.values
                .get(name)
                .map(|text| {
                    text.parse()
                        .map_err(|_| format!("--{name}: {text} is not a number"))
                })
                .transpose()
        }

        fn flag(&self, name: &str) -> bool {
            self.flags.iter().any(|flag| flag == name)
        }
    }

    /// The recording that is meant: the one named, or the only one.
    fn recording(args: &Args, dir: &Path) -> Result<u64, String> {
        let found = recordings(dir).map_err(|error| error.to_string())?;
        if let Some(text) = args.values.get("id") {
            return u64::from_str_radix(text, 16)
                .ok()
                .filter(|id| found.contains_key(id))
                .ok_or(format!("there is no recording {text} in {}", dir.display()));
        }
        let mut ids = found.keys();
        match (ids.next(), ids.next()) {
            (Some(id), None) => Ok(*id),
            (None, _) => Err(format!("there is no recording in {}", dir.display())),
            _ => Err(format!(
                "there are {} recordings in {}: name one with --id",
                found.len(),
                dir.display()
            )),
        }
    }

    fn list(dir: &Path) -> Result<(), String> {
        for (id, segments) in recordings(dir).map_err(|error| error.to_string())? {
            let what = match Reader::open(dir, id) {
                Ok(reader) => {
                    let header = reader.header();
                    format!(
                        "begun at {} s since 1970, shred version {}",
                        header.real_ns / 1_000_000_000,
                        header.shred_version
                    )
                }
                Err(error) => error.to_string(),
            };
            println!("{id:016x}: {segments} files, {what}");
        }
        Ok(())
    }

    fn rings(args: &Args) -> Result<(), String> {
        let dir = PathBuf::from(args.needed("recording")?);
        let id = recording(args, &dir)?;
        let mut reader = Reader::open(&dir, id).map_err(|error| error.to_string())?;
        let mut rings = Rings::default();
        let read = rings.read(&mut reader);
        print!("{rings}");
        println!("{INACCURACIES}");
        read.map_err(|error| format!("only up to here: {error}"))?;
        if let Some(Tail::Cut { bytes, .. } | Tail::NotSynced { bytes, .. }) = reader.tail() {
            println!("the recording was cut off; its last {bytes} bytes cannot be read");
        }
        Ok(())
    }

    fn start_file(args: &Args) -> Result<(), String> {
        let dir = PathBuf::from(args.needed("recording")?);
        let out = PathBuf::from(args.needed("out")?);
        let from_slot = args.number("from-slot")?.unwrap_or(0);
        let id = recording(args, &dir)?;
        let made = from_recording(&dir, id, from_slot, &out).map_err(|error| error.to_string())?;
        println!(
            "{}: slot {} (bank {}), {} accounts, {} keys of accounts that do not exist",
            out.display(),
            made.bank.0,
            made.bank.1,
            made.accounts,
            made.missing
        );
        println!(
            "{} of them can have been written since without a record and are not used without \
             --allow-stale; {} keys could not be told",
            made.stale,
            made.unknown.len()
        );
        if let Some(path) = args.path("unknown") {
            write_keys(&path, &made.unknown)
                .map_err(|error| format!("{}: {error}", path.display()))?;
        }
        Ok(())
    }

    fn play(args: &Args) -> Result<End, String> {
        let dir = PathBuf::from(args.needed("recording")?);
        let mode = match args.needed("mode")? {
            "original" => Mode::Original,
            "fast" => Mode::Fast,
            other => {
                return Ok(End::Usage(format!(
                    "--mode is original or fast, not {other}"
                )));
            }
        };
        let exit = Arc::new(AtomicBool::new(false));
        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            signal_hook::flag::register(signal, Arc::clone(&exit))
                .map_err(|error| format!("signals: {error}"))?;
        }
        let options = Options {
            recording: recording(args, &dir)?,
            dir,
            start: PathBuf::from(args.needed("start")?),
            socket: PathBuf::from(args.needed("socket")?),
            mode,
            ring_bytes: args.number("ring-bytes")?,
            leniency: Leniency {
                stale: args.flag("allow-stale"),
                missing: args.flag("unknown-as-missing"),
                still_missing: args.flag("missing-stays-missing"),
            },
            table: args.path("table"),
            unanswered: args.path("unanswered"),
            linger: Duration::from_millis(args.number("linger-ms")?.unwrap_or(1_000)),
            exit,
        };
        let prepared = Prepared::new(options)?;
        for note in &prepared.notes {
            println!("{note}");
        }
        let report = prepared.run(|line| println!("{line}"))?;
        println!("{report}");
        Ok(if report.stopped.is_none() {
            End::Done
        } else {
            End::StoppedEarly
        })
    }

    pub fn run() -> End {
        let mut args = std::env::args().skip(1);
        let command = args.next().unwrap_or_default();
        let (named, alone): (&[&str], &[&str]) = match command.as_str() {
            "list" => (&["recording"], &[]),
            "rings" => (&["recording", "id"], &[]),
            "start-file" => (&["recording", "id", "from-slot", "out", "unknown"], &[]),
            "play" => (
                &[
                    "recording",
                    "id",
                    "start",
                    "socket",
                    "mode",
                    "ring-bytes",
                    "linger-ms",
                    "table",
                    "unanswered",
                ],
                &["allow-stale", "missing-stays-missing", "unknown-as-missing"],
            ),
            _ => return End::Usage(usage()),
        };
        let args = match Args::parse(args, named, alone) {
            Ok(args) => args,
            Err(error) => return End::Usage(format!("{error}\n{}", usage())),
        };
        let done = match command.as_str() {
            "list" => args
                .needed("recording")
                .and_then(|dir| list(Path::new(dir)))
                .map(|()| End::Done),
            "rings" => rings(&args).map(|()| End::Done),
            "start-file" => start_file(&args).map(|()| End::Done),
            _ => play(&args),
        };
        done.unwrap_or_else(End::Failed)
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn main() -> std::process::ExitCode {
    agave_logger::setup_with_default("warn");
    match program::run() {
        program::End::Done => 0.into(),
        program::End::Failed(error) => {
            eprintln!("mev-feed-replay: {error}");
            1.into()
        }
        program::End::Usage(error) => {
            eprintln!("mev-feed-replay: {error}");
            2.into()
        }
        program::End::StoppedEarly => 3.into(),
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn main() {
    eprintln!("mev-feed-replay: Linux with glibc only");
}
