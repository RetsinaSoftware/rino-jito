//! How fast the recorder takes records, and what a callback costs.
//!
//! ```text
//! recorder_load DIR RECORDS_PER_SECOND RECORD_BYTES SECONDS CPU
//! ```
//!
//! Calls the module's callback from a thread on `CPU`, as the runner does,
//! with records of one size evenly spaced, and lets it write to `DIR` with
//! the default buffer. Prints the callback times, what was dropped, and
//! whether the files hold every record.

use {
    mev_api::{
        abi::{FEED_VERSION, Host, HostBackend, HostTable, MevModule, Record, Refused},
        wire::KIND_TX_COMMIT,
    },
    mev_feed_file::{
        ENTRY_END, ENTRY_GAP, ENTRY_RECORD, End,
        read::{Reader, recordings},
    },
    mev_feed_recorder::{Recorder, settings::Settings, writer::Files},
    std::{
        path::Path,
        sync::atomic::Ordering,
        time::{Duration, Instant},
    },
};

struct Quiet;

impl HostBackend for Quiet {
    fn inject(&self, _request: &[u8]) -> Result<(), Refused> {
        Err(Refused::Invalid)
    }
    fn subscribe(&self, _body: &[u8]) -> Result<(), Refused> {
        Ok(())
    }
    fn query(&self, _kind: u16, _request: &[u8]) -> Result<(), Refused> {
        Ok(())
    }
    fn log(&self, _level: u32, message: &[u8]) {
        println!("{}", String::from_utf8_lossy(message));
    }
}

fn pin(cpu: usize) {
    // SAFETY: all-zero is an empty set; `cpu` is checked; plain system
    // call on the calling thread.
    let rc = unsafe {
        let mut set: libc::cpu_set_t = core::mem::zeroed();
        assert!(cpu < libc::CPU_SETSIZE as usize);
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, core::mem::size_of_val(&set), &set)
    };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
}

fn quantile(sorted: &[u32], per_mille: usize) -> u32 {
    let rank = sorted.len().saturating_mul(per_mille).div_ceil(1000);
    sorted.get(rank.saturating_sub(1)).copied().unwrap_or(0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, dir, rate, bytes, seconds, cpu] = &args[..] else {
        panic!("recorder_load DIR RECORDS_PER_SECOND RECORD_BYTES SECONDS CPU");
    };
    let number = |text: &String| text.parse::<u64>().expect("a number");
    let (rate, seconds) = (number(rate), number(seconds));
    let payload_bytes = usize::try_from(number(bytes)).expect("a size");
    let before = recordings(Path::new(dir)).expect("the directory");
    assert!(before.is_empty(), "DIR holds recordings");

    let settings = Settings::parse(&format!(
        "full_write_set=1\ndir={dir}\nmax_secs={}\nmin_free_bytes=50000000000",
        seconds.saturating_add(60)
    ))
    .expect("settings");
    let table = HostTable::leak(Quiet, 1, [1; 32], FEED_VERSION, 1);
    // SAFETY: the table is complete and lives as long as the process.
    let host = unsafe { Host::from_raw(table.as_ptr()) }.expect("host");
    let mut recorder = Recorder::with_disk(host, &settings, Files::default()).expect("recorder");
    // As in the runner, after the module has made its threads.
    pin(usize::try_from(number(cpu)).expect("a CPU"));

    let total = rate.saturating_mul(seconds);
    let mut times = vec![1u32; usize::try_from(total).expect("a count")];
    let mut payload = vec![0x5Au8; payload_bytes];
    let start = Instant::now();
    let mut late = 0u64;
    for (seq, time) in (0u64..).zip(&mut times) {
        let due = Duration::from_nanos(
            seq.saturating_mul(1_000_000_000)
                .checked_div(rate)
                .expect("a rate"),
        );
        let mut now = start.elapsed();
        if now > due.saturating_add(Duration::from_millis(1)) {
            late = late.saturating_add(1);
        }
        while now < due {
            core::hint::spin_loop();
            now = start.elapsed();
        }
        if let Some(head) = payload.first_chunk_mut::<8>() {
            *head = seq.to_le_bytes();
        }
        let record = Record {
            kind: KIND_TX_COMMIT,
            flags: 0,
            seq,
            ring_id: 4,
            payload: &payload,
        };
        let begin = Instant::now();
        recorder.on_record(record);
        *time = u32::try_from(begin.elapsed().as_nanos()).unwrap_or(u32::MAX);
    }
    let ran = start.elapsed();
    let dropped = recorder.shared().dropped.load(Ordering::Relaxed);
    let begin = Instant::now();
    drop(recorder);
    let ending = begin.elapsed();
    times.sort_unstable();
    println!(
        "rate={rate}/s payload={payload_bytes} seconds={:.3} records={total} late_by_1ms={late} \
         dropped={dropped} callback_ns p50={} p99={} p999={} max={} end_ms={}",
        ran.as_secs_f64(),
        quantile(&times, 500),
        quantile(&times, 990),
        quantile(&times, 999),
        times.last().copied().unwrap_or(0),
        ending.as_millis(),
    );

    let (id, segments) = recordings(Path::new(dir))
        .expect("the directory")
        .pop_first()
        .expect("a recording");
    let mut reader = Reader::open(Path::new(dir), id).expect("the recording");
    let (mut next, mut gaps, mut end) = (0u64, 0u64, None);
    while let Some(entry) = reader.next_entry().expect("an entry") {
        match entry.head.entry_type {
            ENTRY_RECORD => {
                assert_eq!(entry.payload.len(), payload_bytes);
                assert!(entry.payload.starts_with(&entry.head.seq.to_le_bytes()));
                assert!(gaps > 0 || entry.head.seq == next, "a hole without a gap");
                next = entry.head.seq.saturating_add(1);
            }
            ENTRY_GAP => gaps = gaps.saturating_add(1),
            ENTRY_END => end = End::parse(entry.payload),
            _ => {}
        }
    }
    println!(
        "files: segments={segments} gaps={gaps} {end:?} {:?}",
        reader.tail()
    );
}
