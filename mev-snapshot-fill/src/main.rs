//! The fill tool. See the [library](mev_snapshot_fill) and OPERATOR.md.

use {
    mev_pool_cache::fill::{Error as FileError, REQUEST_NAME, RESULT_NAME, Why, read_request},
    mev_snapshot_fill::{
        fill::{Failure, Job, LeftOut, Source, is_answered, newest_of, open},
        pace::lower_priority,
        stay::{Service, Timing},
        sums::Sums,
    },
    std::{
        io::Write,
        path::PathBuf,
        process::ExitCode,
        sync::atomic::{AtomicBool, Ordering},
    },
};

const USAGE: &str = "\
usage: mev-snapshot-fill --dir DIR [options] --archives DIR...
       mev-snapshot-fill --dir DIR [options] [--full PATH] [--incremental PATH]

Reads the accounts that a module asks for out of snapshot archives.

  --dir DIR            where the module writes fill.request and this tool
                       writes fill.result
  --archives DIR       take the best archives in this directory; may be given
                       more than once
  --full PATH          read this full snapshot archive
  --incremental PATH   read this incremental snapshot archive
  --sha256 FILE        the sums of the archives, as sha256sum prints them,
                       made where the archives come from; compared in the
                       same read. An archive whose sum differs gives no
                       result, one that FILE does not name is not compared
  --bytes-per-second N read no faster than this from the archives
  --max-bytes N        memory for what passes the filter (default 8589934592)
  --stay               stay running: look at the request every few seconds,
                       also while an archive is read, and answer whatever
                       is asked. Ends on SIGTERM with exit code 0
  --normal-priority    do not lower the priority for processor and disk

Exit code: 0 a result is there, 1 failed, 2 no archive reaches the slot needed
yet, or the module asked for something else meanwhile: try again later, 3 there is no request, 64 \
                     wrong usage.
";

struct Args {
    dir: PathBuf,
    source: Source,
    sha256: Option<PathBuf>,
    bytes_per_second: Option<u64>,
    max_bytes: u64,
    stay: bool,
    normal_priority: bool,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let (mut dir, mut full, mut incremental) = (None, None, None);
    let mut archives = Vec::new();
    let mut sha256 = None;
    let mut bytes_per_second = None;
    let mut max_bytes = 8 << 30;
    let (mut stay, mut normal_priority) = (false, false);
    while let Some(name) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{name} needs a value"));
        let number = |text: String| {
            text.parse::<u64>()
                .ok()
                .filter(|number| *number > 0)
                .ok_or_else(|| format!("{name}: {text:?} is not a number above 0"))
        };
        match name.as_str() {
            "--dir" => dir = Some(PathBuf::from(value()?)),
            "--archives" => archives.push(PathBuf::from(value()?)),
            "--full" => full = Some(PathBuf::from(value()?)),
            "--incremental" => incremental = Some(PathBuf::from(value()?)),
            "--sha256" => sha256 = Some(PathBuf::from(value()?)),
            "--bytes-per-second" => bytes_per_second = Some(number(value()?)?),
            "--max-bytes" => max_bytes = number(value()?)?,
            "--stay" => stay = true,
            "--normal-priority" => normal_priority = true,
            _ => return Err(format!("unknown argument {name:?}")),
        }
    }
    let named = full.is_some() || incremental.is_some();
    let source = match (archives.is_empty(), named) {
        (true, true) => Source::Paths { full, incremental },
        (false, false) => Source::Directories(archives),
        _ => return Err("either --archives, or --full and --incremental, is needed".to_owned()),
    };
    Ok(Args {
        dir: dir.ok_or("--dir is needed")?,
        source,
        sha256,
        bytes_per_second,
        max_bytes,
        stay,
        normal_priority,
    })
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// Ends the work in order: nothing stays under a temporary name.
fn end_on_signals() {
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(signal, handler) };
    }
}

/// A line of the log. A reader that has gone does not end the tool.
fn log(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "mev-snapshot-fill: {line}");
    let _ = out.flush();
}

fn run(args: &Args) -> Result<(), Failure> {
    let request_path = args.dir.join(REQUEST_NAME);
    let ask =
        || read_request(&request_path).map_err(|error| Failure::File(request_path.clone(), error));
    let request = ask()?;
    log(&format!(
        "request: number={} least_slot={} has_through={} shred_version={} terms={}",
        request.number,
        request.least_slot,
        request
            .has_through
            .map_or_else(|| "-".to_owned(), |slot| slot.to_string()),
        request.shred_version,
        request.filter.terms.len()
    ));
    let sums = match &args.sha256 {
        None => Sums::default(),
        Some(path) => {
            Sums::read(path).map_err(|error| Failure::File(path.clone(), FileError::Io(error)))?
        }
    };
    let result_path = args.dir.join(RESULT_NAME);
    if is_answered(&result_path, &request, &sums, &mut None) {
        log("there is a result for it already");
        return Ok(());
    }
    let mut left_out = LeftOut::default();
    if let Some(refused) = request.refused
        && refused.why == Why::Ledger
        && let Some((path, id)) = newest_of(&result_path, refused.number, &args.source)
    {
        log(&format!(
            "the module refused result {} ({}): {} is left out",
            refused.number,
            refused.why,
            path.display()
        ));
        left_out.add(path, id);
    }
    let archives = open(&args.source, &request, &sums, &left_out)?;
    let job = Job {
        dir: &args.dir,
        sums: &sums,
        bytes_per_second: args.bytes_per_second,
        max_bytes: args.max_bytes,
        stop: &STOP,
        look: Timing::default().look,
    };
    job.run(&request, &archives, &mut |line| log(&line))?;
    // Written since the last look.
    if !is_answered(&result_path, &ask()?, &Sums::default(), &mut None) {
        return Err(Failure::Stopped);
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("mev-snapshot-fill: {error}\n\n{USAGE}");
            return ExitCode::from(64);
        }
    };
    end_on_signals();
    if !args.normal_priority
        && let Err(error) = lower_priority()
    {
        eprintln!("mev-snapshot-fill: warning: cannot lower the priority: {error}");
    }
    if args.stay {
        let mut service = Service::new(args.dir, args.source, &STOP, Box::new(|line| log(&line)));
        service.sha256 = args.sha256;
        service.bytes_per_second = args.bytes_per_second;
        service.max_bytes = args.max_bytes;
        service.run();
        log("ended by a signal");
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("mev-snapshot-fill: no result: {failure}");
            ExitCode::from(match failure {
                Failure::NoneYet { .. } => 2,
                Failure::Stopped if !STOP.load(Ordering::Relaxed) => 2,
                Failure::File(path, FileError::Missing) if path.ends_with(REQUEST_NAME) => 3,
                _ => 1,
            })
        }
    }
}
