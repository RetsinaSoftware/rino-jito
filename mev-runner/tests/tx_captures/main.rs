//! Opt-in check of captured `TX_COMMIT` records against the real runner.
//!
//! `MEV_TX_CAPTURES` names consumer-side captures of `TX_COMMIT` payloads
//! (`:`-separated files, or directories whose `*.bin` files are taken in
//! name order): the files the runtime differential tests write under
//! `MEV_TX_CANDIDATE_EXPORT_DIR` and the bench writes with
//! `--export-record` / `--export-fixed`, for the staged publisher and each
//! candidate. Without the variable the test prints that it was skipped and
//! checks nothing.
//!
//! Every capture is the payload a consumer copied out of a ring (the exact
//! record body and the zero bytes up to the 16-byte record unit). For each
//! file, in the order given:
//!
//! - here: it parses as `FeedRecord::parse_exact(KIND_TX_COMMIT, ..)` (a
//!   ring payload: the record and exactly its padding) and as
//!   `TxCommitView::parse(.., Framing::RingPayload)`; the exact body length
//!   is found with `Framing::Exact` (the payload, or the payload less 8
//!   zero bytes), and the transport record is the payload and the 16-byte
//!   ring header. Its decoded identity and an FNV-1a checksum are printed;
//! - through the real `mev-runner` process and the probe module (the e2e
//!   harness, unchanged): the bytes are published on a pool ring and the
//!   probe, which decodes every payload with `FeedRecord::parse_exact` before it
//!   logs it, must log one `probe: rec` of kind `TX_COMMIT`, on that ring,
//!   with the published sequence and exactly the file's length, and no
//!   `probe: decode-error`.
//!
//! The fake validator here is the harness's with larger rings and record
//! budget ([`capture_layout`], [`capture_limits`], through the Welcome and
//! the mapping): five feed rings of 2 MiB, so a pool ring carries records
//! up to a quarter of it (512 KiB with the header), which takes every
//! capture of the 2, 16, 64 and 256 KiB benchmark records. A capture
//! beyond that is not published; it is listed as excluded and still
//! checked here.
//!
//! The probe also runs with `record_dir`: for each record it writes the
//! FNV-1a checksum it computed of the payload it was handed and the fixed
//! fields it decoded, and that line must be exactly the one computed here
//! from the file (same ring, sequence, length, checksum and fields), so the
//! module is shown to have been handed the file's bytes.
//!
//! `MEV_TX_CAPTURES_IDENTICAL=1` additionally requires all the files to be
//! byte-identical (the fixed-prefix captures of one transaction from every
//! method).
//!
//! ```text
//! MEV_TX_CAPTURES=/dir/of/exports:/path/tx0.sampled-mixed.fixed.bin \
//!     cargo test -p mev-runner --test tx_captures -- --nocapture
//! ```
#![cfg(target_os = "linux")]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    // Only part of the shared harness is used here.
    dead_code
)]

#[path = "../e2e/harness.rs"]
mod harness;

use {
    harness::{EXIT_CLEAN, Listener, POOL_A, RunnerArgs, TempDir, Validator, attach, wait_until},
    mev_api::{
        control::Frame,
        layout::{LayoutConfig, Limits},
        ring::HEADER_BYTES,
        wire::{FeedRecord, Framing, KIND_TX_COMMIT, TxCommitView},
    },
    std::path::PathBuf,
};

const CAPTURES: &str = "MEV_TX_CAPTURES";
const IDENTICAL: &str = "MEV_TX_CAPTURES_IDENTICAL";

/// This test's geometry: rings 0 to 3 fixed, ring 4 ([`POOL_A`]) the one
/// pool ring, 2 MiB each.
fn capture_layout() -> LayoutConfig {
    LayoutConfig {
        feed_ring_count: 5,
        feed_ring_bytes: 2 << 20,
        inject_ring_bytes: 32_768,
        query_ring_bytes: 65_536,
    }
}

/// This test's validator budgets: a 1 MiB record budget, so the ring's
/// quarter decides.
fn capture_limits() -> Limits {
    Limits {
        max_record_bytes: 1 << 20,
        ..Limits::default()
    }
}

/// The line the probe's `record_dir` writes for `bytes` published as
/// `seq` on `ring`, computed here from the file.
fn expected_record_line(bytes: &[u8], ring: u32, seq: u64) -> String {
    let view = TxCommitView::parse(bytes, Framing::RingPayload).unwrap();
    let fixed = &view.fixed;
    format!(
        "ring={ring} seq={seq} len={} fnv={:016x} slot={} bank={} commit_seq={} publish_ns={} \
         tx_index={} err={} flags={} num_writes={} writes={} body_len={} body={}\n",
        bytes.len(),
        checksum(bytes),
        fixed.prefix.slot,
        fixed.prefix.bank_id,
        fixed.prefix.commit_seq,
        fixed.prefix.publish_ns,
        fixed.tx_index,
        fixed.err_code,
        fixed.tx_flags,
        fixed.num_writes,
        view.writes().count(),
        fixed.body_len,
        u8::from(view.body().is_some()),
    )
}

/// FNV-1a, as the probe's own checksum.
fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// The files named by the variable, directories expanded.
fn capture_files(list: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in list.split(':').filter(|entry| !entry.is_empty()) {
        let path = PathBuf::from(entry);
        if path.is_dir() {
            let mut found: Vec<PathBuf> = std::fs::read_dir(&path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "bin"))
                .collect();
            found.sort();
            files.extend(found);
        } else {
            files.push(path);
        }
    }
    files
}

/// Checks one capture locally and prints what it is. Returns the exact body
/// length.
fn describe(path: &std::path::Path, bytes: &[u8]) -> usize {
    let name = path.display();
    assert_eq!(
        bytes.len() % 16,
        0,
        "{name}: {} bytes is not a ring payload (whole 16-byte units)",
        bytes.len()
    );
    // A ring payload: the record and exactly its zero padding to 16.
    assert!(
        matches!(
            FeedRecord::parse_exact(KIND_TX_COMMIT, bytes),
            Ok(FeedRecord::TxCommit(_))
        ),
        "{name}: not a TX_COMMIT payload: {:?}",
        FeedRecord::parse_exact(KIND_TX_COMMIT, bytes).err()
    );
    let view = TxCommitView::parse(bytes, Framing::RingPayload)
        .unwrap_or_else(|error| panic!("{name}: {error:?}"));
    // The exact body: the payload, or the payload less its 8 zero bytes.
    let exact = if TxCommitView::parse(bytes, Framing::Exact).is_ok() {
        bytes.len()
    } else {
        let exact = bytes.len() - 8;
        assert!(
            bytes[exact..].iter().all(|byte| *byte == 0)
                && TxCommitView::parse(&bytes[..exact], Framing::Exact).is_ok(),
            "{name}: no exact body of {} or {exact} bytes",
            bytes.len()
        );
        exact
    };
    let fixed = &view.fixed;
    let signature: String = fixed.signature[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!(
        "tx_captures: {name}: payload {} bytes (exact body {exact} + {} padding), transport \
         record {} bytes, fnv1a {:#018x}; sig {signature}.. slot {} bank {} commit_seq {} \
         publish_ns {} tx_index {} err {} flags {:#04x} writes {}/{} body_len {} ({})",
        bytes.len(),
        bytes.len() - exact,
        bytes.len() as u64 + HEADER_BYTES,
        checksum(bytes),
        fixed.prefix.slot,
        fixed.prefix.bank_id,
        fixed.prefix.commit_seq,
        fixed.prefix.publish_ns,
        fixed.tx_index,
        fixed.err_code,
        fixed.tx_flags,
        view.writes().count(),
        fixed.num_writes,
        fixed.body_len,
        if view.body().is_some() {
            "body"
        } else {
            "body omitted"
        },
    );
    assert_eq!(
        view.writes().count(),
        usize::from(fixed.num_writes),
        "{name}"
    );
    assert_eq!(view.body().is_none(), fixed.body_omitted(), "{name}");
    exact
}

fn field(line: &str, key: &str) -> u64 {
    let start = line
        .find(key)
        .unwrap_or_else(|| panic!("no {key} in {line}"))
        + key.len();
    line[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap_or_else(|_| panic!("{key} is not followed by a number in {line}"))
}

/// `(kind, ring, seq, len)` of every callback the probe logged.
fn recs(lines: &[String]) -> Vec<(u64, u64, u64, u64)> {
    lines
        .iter()
        .filter(|line| line.contains("probe: rec "))
        .map(|line| {
            (
                field(line, " kind="),
                field(line, " ring="),
                field(line, " seq="),
                field(line, " len="),
            )
        })
        .collect()
}

#[test]
fn captured_tx_commit_payloads_reach_the_module_through_the_real_runner() {
    let Ok(list) = std::env::var(CAPTURES) else {
        println!("tx_captures: skipped, {CAPTURES} is not set (see the module docs)");
        return;
    };
    let files = capture_files(&list);
    assert!(!files.is_empty(), "{CAPTURES}={list} names no capture");
    let captures: Vec<(PathBuf, Vec<u8>)> = files
        .into_iter()
        .map(|path| {
            let bytes =
                std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            (path, bytes)
        })
        .collect();
    for (path, bytes) in &captures {
        describe(path, bytes);
    }
    if std::env::var(IDENTICAL).is_ok_and(|value| value == "1") {
        let (first, want) = &captures[0];
        for (path, bytes) in &captures[1..] {
            assert!(
                bytes == want,
                "{} differs from {} (first difference at byte {:?}, {} and {} bytes)",
                path.display(),
                first.display(),
                bytes.iter().zip(want).position(|(a, b)| a != b),
                bytes.len(),
                want.len()
            );
        }
        println!(
            "tx_captures: all {} captures are byte-identical",
            captures.len()
        );
    }

    let dir = TempDir::new("txcap");
    let record_dir = TempDir::new("txrec");
    let listener = Listener::bind(&dir);
    let layout = capture_layout();
    let mut validator = Validator::with_config_and_limits(&layout, &capture_limits());
    let mut session = validator.session(1);
    let args = RunnerArgs::probe(
        "park:100",
        &[
            "log_records=1".to_string(),
            format!("record_dir={}", record_dir.path().display()),
        ],
    );
    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
    validator.activate(&session);

    let max_payload = u64::from(
        validator
            .region
            .limits()
            .ring_max_record(layout.feed_ring_bytes),
    ) - HEADER_BYTES;
    println!("tx_captures: pool ring records up to {max_payload} payload bytes");
    let mut delivered = 0usize;
    let mut excluded = 0usize;
    for (path, bytes) in &captures {
        let name = path.display();
        if bytes.len() as u64 > max_payload {
            excluded += 1;
            println!(
                "tx_captures: {name}: EXCLUDED from the runner check: {} payload bytes exceed the \
                 fixture's record limit ({max_payload} payload bytes); checked locally only",
                bytes.len()
            );
            continue;
        }
        let seq = validator.put(&mut session, POOL_A, KIND_TX_COMMIT, bytes);
        validator.wake(&session);
        delivered += 1;
        // One record at a time: the ring never fills and the log line is
        // this capture's.
        let lines = runner.wait_lines("the capture's callback", |lines| {
            lines
                .iter()
                .any(|line| line.contains("probe: decode-error"))
                || recs(lines).len() >= delivered
        });
        let errors: Vec<&String> = lines
            .iter()
            .filter(|line| line.contains("probe: decode-error"))
            .collect();
        assert!(errors.is_empty(), "{name}: {errors:#?}");
        let seen = recs(&lines);
        assert_eq!(seen.len(), delivered, "{name}: extra callbacks {seen:?}");
        assert_eq!(
            seen[delivered - 1],
            (
                u64::from(KIND_TX_COMMIT),
                u64::from(POOL_A),
                seq,
                bytes.len() as u64
            ),
            "{name}: (kind, ring, seq, len) the module was given"
        );
        // What the module computed of the bytes it was handed.
        let file = record_dir.path().join(format!("rec-{seq}"));
        wait_until(Some(&mut runner), "the probe's record file", || {
            file.exists()
        });
        let got = std::fs::read_to_string(&file).unwrap();
        let want = expected_record_line(bytes, POOL_A, seq);
        assert_eq!(got, want, "{name}: the module's checksum and fields");
        println!(
            "tx_captures: {name}: decoded by the module in the runner: seq {seq}, payload {} \
             bytes, transport record {} bytes, module checksum and fields equal",
            bytes.len(),
            bytes.len() as u64 + HEADER_BYTES
        );
    }

    runner.signal(libc::SIGTERM);
    let frames = peer.read_to_eof();
    let last = frames.last().expect("a Goodbye before EOF");
    assert!(
        matches!(Frame::parse(last), Ok(Frame::Goodbye(_))),
        "last frame is not a Goodbye: {last:?}"
    );
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    println!(
        "tx_captures: {} captures: {delivered} decoded through the runner, {excluded} excluded",
        captures.len()
    );
}
