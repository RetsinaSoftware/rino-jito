// The lean core of the `TX_COMMIT` harness: the fixture, the clocks, the
// pinning, the pacing, the ring consumer and the statistics. No `mev-host`
// or `mev-api` dev API is used here, so this file is shared verbatim by the
// diagnostic bench (`runtime/benches/mev_tx_commit.rs`, `include!`d into
// its `imp`) and the native acceptance driver (`dev-bins/mev-tx-accept`,
// built without `dev-context-only-utils` on `mev-host` and `mev-api`). The
// including module supplies the imports.

/// The read-only, non-signer account the distinct-boundary fixture adds
/// to the transfer: never stored (it loads as an empty account), never
/// subscribed, ordered after the all-zero System Program among the
/// read-only non-signers.
const IGNORED_KEY: [u8; 32] = [0xEE; 32];
const TRANSFER_LAMPORTS: u64 = 1_000_000;

/// Which transaction the fixture executes (`--fixture`); chosen once,
/// before the bank is built, never per call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FixtureKind {
    /// `system_transaction::transfer`: keys `[payer, destination,
    /// System]`.
    Primary,
    /// The same transfer with [`IGNORED_KEY`] appended to the
    /// instruction's accounts read-only: keys `[payer, destination,
    /// System, IGNORED_KEY]`. The default.
    DistinctBoundary,
}

impl FixtureKind {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "primary" => Ok(Self::Primary),
            "distinct-boundary" => Ok(Self::DistinctBoundary),
            other => Err(format!(
                "--fixture: {other} is not distinct-boundary or primary"
            )),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::DistinctBoundary => "distinct-boundary",
        }
    }

    /// Message keys.
    fn num_keys(self) -> u32 {
        match self {
            Self::Primary => 3,
            Self::DistinctBoundary => 4,
        }
    }

    /// Distinct keys the decision looks up: every message key, then the
    /// destination's owner (System, the payer's owner, is a message key
    /// already). 4 and 5.
    fn distinct_keys(self) -> u32 {
        self.num_keys() + 1
    }

    /// The transfer instruction's account indexes.
    fn instruction_accounts(self) -> &'static [u16] {
        match self {
            Self::Primary => &[0, 1],
            Self::DistinctBoundary => &[0, 1, 3],
        }
    }

    /// `TxBody` length from the wire layout (`mev_api::wire::tx`): the
    /// 48-byte fixed part, 32 bytes per key, the writable bitmap padded
    /// to 8 (one word up to 64 keys), and the one instruction's 8-byte
    /// header, 2 bytes per account index and the 12-byte transfer data
    /// (`u32` tag, `u64` lamports), padded to 8. 176 and 216.
    fn body_len(self) -> u32 {
        let instruction = 8 + 2 * self.instruction_accounts().len() as u32 + 12;
        48 + 32 * self.num_keys() + 8 + instruction.next_multiple_of(8)
    }

    /// Bytes of a record of the fixture besides the destination's data:
    /// the 16-byte header, the 144-byte fixed part, the body and two
    /// 88-byte entries. 512 and 552. Checked against the plan in every
    /// run.
    fn record_overhead(self) -> u32 {
        16 + 144 + self.body_len() + 2 * 88
    }

    /// The sampled decision's lookups by role
    /// ([`tx_bench::DecisionVisits`]) from the geometry alone. Stored
    /// owners in store order: System (the payer), then the destination's
    /// owner; they differ, so neither is an adjacent repeat. `selected`:
    /// the destination's owner is subscribed (no message key is).
    fn expected_visits(self, selected: bool) -> tx_bench::DecisionVisits {
        // Every message key is looked up, then the destination's owner.
        // System is a message key, so its answer is known. (Runs archived
        // before the once-per-key decision looked it up again: 2 and 1.)
        tx_bench::DecisionVisits {
            selected,
            message_keys: u64::from(self.num_keys()),
            owner_lookups: 1,
            owner_lookups_of_message_keys: 0,
            repeated_owner_lookups: 0,
            adjacent_skips: 0,
        }
    }
}

fn visits_json(visits: &tx_bench::DecisionVisits) -> Value {
    json!({
        "selected": visits.selected,
        "message_keys": visits.message_keys,
        "owner_lookups": visits.owner_lookups,
        "owner_lookups_of_message_keys": visits.owner_lookups_of_message_keys,
        "adjacent_skips": visits.adjacent_skips,
    })
}
const LAMPORTS_PER_SIGNATURE: u64 = 5_000;
/// Waiting this long for anything is a failure, not a slow run.
const STALL_NS: u64 = 30_000_000_000;

fn emit(value: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

/// `CLOCK_MONOTONIC` in nanoseconds (vDSO, no system call): the clock the
/// publisher stamps `publish_ns` with.
#[inline(always)]
fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    (ts.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as u64)
}

/// Pins the calling thread to `cpu` and confirms that it runs there.
fn pin(cpu: usize) -> Result<(), String> {
    if cpu >= libc::CPU_SETSIZE as usize {
        return Err(format!("cpu {cpu} out of range"));
    }
    // SAFETY: an all-zero `cpu_set_t` is a valid empty set; `cpu` is
    // within it; 0 names the calling thread.
    let rc = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw const set)
    };
    if rc != 0 {
        return Err(format!(
            "sched_setaffinity({cpu}): {}",
            std::io::Error::last_os_error()
        ));
    }
    let on = current_cpu();
    if on != cpu as i64 {
        return Err(format!("pinned to cpu {cpu} but running on {on}"));
    }
    Ok(())
}

fn current_cpu() -> i64 {
    // SAFETY: no preconditions.
    i64::from(unsafe { libc::sched_getcpu() })
}

/// Page faults and context switches of the calling thread so far.
#[derive(Clone, Copy, Debug, Default)]
struct Usage {
    minor_faults: i64,
    major_faults: i64,
    voluntary_switches: i64,
    involuntary_switches: i64,
}

fn thread_usage() -> Usage {
    // SAFETY: an all-zero `rusage` is valid and writable.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_THREAD, &raw mut usage);
        usage
    };
    Usage {
        minor_faults: usage.ru_minflt as i64,
        major_faults: usage.ru_majflt as i64,
        voluntary_switches: usage.ru_nvcsw as i64,
        involuntary_switches: usage.ru_nivcsw as i64,
    }
}

fn usage_delta(before: Usage, after: Usage) -> Value {
    json!({
        "minor_faults": after.minor_faults - before.minor_faults,
        "major_faults": after.major_faults - before.major_faults,
        "voluntary_switches": after.voluntary_switches - before.voluntary_switches,
        "involuntary_switches": after.involuntary_switches - before.involuntary_switches,
    })
}

macro_rules! totals_fields {
    ($map:ident, $value:expr; $($field:ident),+ $(,)?) => {
        $( $map.insert(stringify!($field).to_string(), json!($value(|t: &FeedTotals| t.$field))); )+
    };
}

/// `after - before` of every feed counter.
fn totals_delta(before: &FeedTotals, after: &FeedTotals) -> Value {
    let mut map = Map::new();
    let delta = |field: fn(&FeedTotals) -> u64| field(after).wrapping_sub(field(before));
    totals_fields!(map, delta;
        taps, tap_ns, published, bytes, filtered, truncated, floor_summaries, call_bytes,
        dropped_ring_full, dropped_no_ring, events_contention, stale, wakes, wakes_deferred,
        deferred_wakes_served, attaches, rejects, subscriptions, tx_commit_plan_fallback_calls,
    );
    map.insert("max_record".to_string(), json!(after.max_record));
    map.insert(
        "detaches".to_string(),
        json!(
            after
                .detaches
                .iter()
                .zip(before.detaches.iter())
                .map(|(a, b)| a.wrapping_sub(*b))
                .collect::<Vec<_>>()
        ),
    );
    Value::Object(map)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Wrapping sum of the little-endian 64-bit words of `bytes` (a short
/// tail counts byte by byte).
#[inline]
fn word_sum(bytes: &[u8]) -> u64 {
    let (words, rest) = bytes.as_chunks::<8>();
    let mut sum = 0u64;
    for word in words {
        sum = sum.wrapping_add(u64::from_le_bytes(*word));
    }
    for byte in rest {
        sum = sum.wrapping_add(u64::from(*byte));
    }
    sum
}

/// The checksum of a record payload without its two dynamic fields
/// (`publish_ns` at 0, `commit_seq` at 24).
#[inline]
fn static_sum(payload: &[u8]) -> u64 {
    word_sum(&payload[8..24]).wrapping_add(word_sum(&payload[32..]))
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

// ----- Fixture -----

struct Fixture {
    kind: FixtureKind,
    bank: Bank,
    transaction: Transaction,
    txs: Vec<RuntimeTransaction<SanitizedTransaction>>,
    payer: Pubkey,
    destination: Pubkey,
    owner: Pubkey,
    /// The message keys the kind's geometry gives, in order, built from
    /// the fixture's own keys (not read from the transaction).
    keys: Vec<Pubkey>,
    blockhash: Hash,
    data: Vec<u8>,
    payer_before: u64,
    destination_before: u64,
}

/// Deterministic, position-dependent account data: a shifted or
/// misplaced copy does not compare equal.
fn pattern(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    (0..len)
        .map(|index| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state as u8) ^ (index as u8)
        })
        .collect()
}

fn fixture(kind: FixtureKind, data_len: usize) -> Fixture {
    let genesis = create_genesis_config(1_000_000_000_000);
    let bank = Bank::new_for_tests(&genesis.genesis_config);
    let system = solana_system_interface::program::id();
    let payer_keypair = keypair_from_seed(&[0x51; 32]).unwrap();
    let payer = payer_keypair.pubkey();
    let destination = Pubkey::new_from_array([0xD5; 32]);
    let owner = Pubkey::new_from_array([0x0E; 32]);
    let blockhash = Hash::new_from_array([0xB7; 32]);
    let data = pattern(data_len);

    let payer_before = 100_000_000_000;
    bank.store_account(&payer, &AccountSharedData::new(payer_before, 0, &system));
    let destination_before = bank
        .get_minimum_balance_for_rent_exemption(data_len)
        .saturating_add(1_000_000_000);
    let mut account = AccountSharedData::new(destination_before, data_len, &owner);
    account.data_as_mut_slice().copy_from_slice(&data);
    bank.store_account(&destination, &account);
    bank.register_recent_blockhash_for_test(&blockhash, Some(LAMPORTS_PER_SIGNATURE));

    let (transaction, keys) = match kind {
        FixtureKind::Primary => (
            system_transaction::transfer(
                &payer_keypair,
                &destination,
                TRANSFER_LAMPORTS,
                blockhash,
            ),
            vec![payer, destination, system],
        ),
        FixtureKind::DistinctBoundary => {
            // The system program checks at least two instruction
            // accounts; the third is passed through unread.
            let ignored = Pubkey::new_from_array(IGNORED_KEY);
            let mut transfer =
                system_instruction::transfer(&payer, &destination, TRANSFER_LAMPORTS);
            transfer
                .accounts
                .push(AccountMeta::new_readonly(ignored, false));
            (
                Transaction::new_signed_with_payer(
                    &[transfer],
                    Some(&payer),
                    &[&payer_keypair],
                    blockhash,
                ),
                vec![payer, destination, system, ignored],
            )
        }
    };
    let txs = vec![RuntimeTransaction::from_transaction_for_tests(
        transaction.clone(),
    )];
    Fixture {
        kind,
        bank,
        transaction,
        txs,
        payer,
        destination,
        owner,
        keys,
        blockhash,
        data,
        payer_before,
        destination_before,
    }
}

/// Loads and executes the fixture's transaction against the bank's
/// current state, without committing: the processing results a commit
/// call is given.
fn execute(fixture: &Fixture) -> Result<Vec<TransactionProcessingResult>, String> {
    let bank = &fixture.bank;
    let batch = bank.prepare_sanitized_batch(&fixture.txs);
    let output = bank.load_and_execute_transactions(
        &batch,
        bank.max_processing_age(),
        &mut ExecuteTimings::default(),
        &mut TransactionErrorMetrics::default(),
        TransactionProcessingConfig {
            account_overrides: None,
            log_messages_bytes_limit: None,
            limit_to_load_programs: false,
            recording_config: ExecutionRecordingConfig::new_single_setting(false),
            drop_on_failure: false,
            all_or_nothing: false,
            strict_nonce_size_check: false,
            drop_noop_transactions: false,
            drop_bail_out_transactions: false,
        },
    );
    drop(batch);
    let results = output.processing_results;
    if results.len() != 1 || !results[0].was_processed_with_successful_result() {
        return Err(format!(
            "the fixture transaction did not execute successfully: {:?}",
            results.first().map(|result| result.flattened_result())
        ));
    }
    Ok(results)
}

/// The same transaction through the bank's own load, execute and commit:
/// the store, the status update and the tap as the validator runs them.
fn commit_anchor(fixture: &Fixture) -> Result<(), String> {
    let bank = &fixture.bank;
    let batch = bank.prepare_sanitized_batch(&fixture.txs);
    let (results, _) = bank
        .load_execute_and_commit_transactions_with_pre_commit_callback_and_indexes(
            &batch,
            ExecutionRecordingConfig::new_single_setting(false),
            &mut ExecuteTimings::default(),
            None,
            |_| Ok(()),
            TransactionIndexes::CommittedFrom(0),
        )
        .map_err(|error| format!("anchor commit: {error:?}"))?;
    drop(batch);
    if results.len() != 1 || results[0].is_err() {
        return Err("the anchor transaction was not committed".to_string());
    }
    Ok(())
}

// ----- Shared state -----

/// On its own cache lines: the consumer writes it for every record, the
/// producer reads it only while pacing, outside the bracket.
#[repr(align(128))]
struct Line<T>(T);

struct Shared {
    /// Records of the run phase (warm-up and timed) the consumer has
    /// verified.
    verified: Line<AtomicU64>,
    abort: Line<AtomicBool>,
    /// `--unselected`: the producer's timed phase is over.
    finished: Line<AtomicBool>,
}

// ----- Pacing -----

/// Waits until fewer than `window` records of the run phase are
/// unverified before call `index`. Not timed.
#[inline(always)]
fn pace(shared: &Shared, index: u64, window: u64) -> Result<(), String> {
    let need = index.saturating_add(1).saturating_sub(window);
    if shared.verified.0.load(Relaxed) >= need {
        return Ok(());
    }
    pace_slow(shared, index, need)
}

#[cold]
#[inline(never)]
fn pace_slow(shared: &Shared, index: u64, need: u64) -> Result<(), String> {
    let start = now_ns();
    let mut spins = 0u64;
    while shared.verified.0.load(Acquire) < need {
        std::hint::spin_loop();
        spins = spins.wrapping_add(1);
        if spins & 0xFFFF == 0 {
            if shared.abort.0.load(Relaxed) {
                return Err("aborted while pacing".to_string());
            }
            if now_ns().wrapping_sub(start) > STALL_NS {
                shared.abort.0.store(true, Release);
                return Err(format!(
                    "call {index}: the consumer verified only {} records after 30 s (a record was \
                     not published, or the consumer stalled)",
                    shared.verified.0.load(Relaxed)
                ));
            }
        }
    }
    Ok(())
}

// ----- Consumer -----

/// The runner side of the session, on the main thread.
struct Feed {
    runner: Runner,
    pool: RunnerRing,
    events: RunnerRing,
}

impl Feed {
    /// Heartbeat, and the events ring kept empty, so that it can never
    /// fill and count drops of its own. (No status source is set, so
    /// `mevStatus` publishes no `BANK_STATUS` and the host's counters
    /// move only with this run's records.)
    fn service(&mut self) -> Result<(), String> {
        self.runner.beat();
        loop {
            match self.events.poll() {
                Ok(FeedPoll::Record(_)) => {}
                Ok(FeedPoll::Loss(loss)) => {
                    return Err(format!("loss on the events ring: {loss:?}"));
                }
                Ok(_) => break,
                Err(fault) => return Err(format!("events ring fault: {fault:?}")),
            }
        }
        self.events.mirror_tail();
        Ok(())
    }

    /// The next record of the pool ring: its sequence and a copy of its
    /// payload.
    fn take_one(&mut self) -> Result<(u64, Vec<u8>), String> {
        let start = now_ns();
        let mut idle = 0u64;
        loop {
            let found = match self.pool.poll() {
                Ok(FeedPoll::Record(view)) => {
                    let header = view.header();
                    if header.kind != KIND_TX_COMMIT {
                        return Err(format!("unexpected record kind {}", header.kind));
                    }
                    Some((header.seq, view.payload().to_vec()))
                }
                Ok(FeedPoll::Loss(loss)) => return Err(format!("loss: {loss:?}")),
                Ok(FeedPoll::Stale) => return Err("the pool ring went stale".to_string()),
                Ok(FeedPoll::Empty | FeedPoll::Inactive) => None,
                Err(fault) => return Err(format!("ring fault: {fault:?}")),
            };
            if let Some(found) = found {
                self.pool.mirror_tail();
                return Ok(found);
            }
            idle = idle.wrapping_add(1);
            if idle & 0xFFFF == 0 {
                self.service()?;
                if now_ns().wrapping_sub(start) > STALL_NS {
                    return Err("no record within 30 s".to_string());
                }
            }
            thread::sleep(Duration::from_micros(50));
        }
    }
}

struct ConsumerReport {
    cpu: i64,
    records: u64,
    measured_records: u64,
    measured_bytes: u64,
    measured_checksum: u64,
    first_measured_seq: u64,
    last_seq: u64,
    first_measured_commit_seq: u64,
    last_commit_seq: u64,
    first_publish_ns: u64,
    last_publish_ns: u64,
    usage_before: Usage,
    usage_after: Usage,
}

/// Verifies `warm + count` records of the run phase against `template`
/// (the oracle body padded to the record payload), spinning.
fn consume(
    feed: &mut Feed,
    shared: &Shared,
    template: &[u8],
    record_bytes: u32,
    mut seq: u64,
    mut commit_seq: u64,
    mut publish_ns: u64,
    warm: u64,
    count: u64,
    mirror_every: u64,
) -> Result<ConsumerReport, String> {
    let total = warm.saturating_add(count);
    let mut report = ConsumerReport {
        cpu: current_cpu(),
        records: 0,
        measured_records: 0,
        measured_bytes: 0,
        measured_checksum: 0,
        first_measured_seq: 0,
        last_seq: seq,
        first_measured_commit_seq: 0,
        last_commit_seq: commit_seq,
        first_publish_ns: 0,
        last_publish_ns: publish_ns,
        usage_before: thread_usage(),
        usage_after: Usage::default(),
    };
    let mut done = 0u64;
    let mut unmirrored = 0u64;
    let mut idle = 0u64;
    let mut idle_since = now_ns();
    while done < total {
        let got = match feed.pool.poll() {
            Ok(FeedPoll::Record(view)) => {
                let header = view.header();
                let payload = view.payload();
                let want_seq = seq.wrapping_add(1);
                let want_commit_seq = commit_seq.wrapping_add(1);
                if header.kind != KIND_TX_COMMIT
                    || header.flags != 0
                    || header.len != record_bytes
                    || header.seq != want_seq
                    || payload.len() != template.len()
                {
                    return Err(format!(
                        "record {done}: header {header:?} with {} payload bytes, expected \
                         TX_COMMIT of {record_bytes} bytes with seq {want_seq}",
                        payload.len()
                    ));
                }
                let got_ns = le_u64(&payload[0..8]);
                let got_commit_seq = le_u64(&payload[24..32]);
                if got_ns < publish_ns || got_commit_seq != want_commit_seq {
                    return Err(format!(
                        "record {done}: publish_ns {got_ns} after {publish_ns}, commit_seq \
                         {got_commit_seq}, expected {want_commit_seq}"
                    ));
                }
                if payload[8..24] != template[8..24] || payload[32..] != template[32..] {
                    let at = payload.iter().zip(template).enumerate().position(
                        |(index, (got, want))| {
                            !(index < 8 || (24..32).contains(&index)) && got != want
                        },
                    );
                    return Err(format!(
                        "record {done} (seq {want_seq}) differs from the oracle at payload byte \
                         {at:?}"
                    ));
                }
                seq = want_seq;
                commit_seq = want_commit_seq;
                publish_ns = got_ns;
                if done >= warm {
                    if done == warm {
                        report.first_measured_seq = seq;
                        report.first_measured_commit_seq = commit_seq;
                        report.first_publish_ns = got_ns;
                    }
                    report.measured_records = report.measured_records.wrapping_add(1);
                    report.measured_bytes =
                        report.measured_bytes.wrapping_add(u64::from(header.len));
                    report.measured_checksum =
                        report.measured_checksum.wrapping_add(static_sum(payload));
                }
                true
            }
            Ok(FeedPoll::Empty) => false,
            Ok(FeedPoll::Loss(loss)) => {
                return Err(format!("record {done}: loss {loss:?}"));
            }
            Ok(FeedPoll::Inactive | FeedPoll::Stale) => {
                return Err(format!("record {done}: the pool ring left the session"));
            }
            Err(fault) => return Err(format!("record {done}: ring fault {fault:?}")),
        };
        if got {
            done = done.wrapping_add(1);
            unmirrored = unmirrored.wrapping_add(1);
            if unmirrored >= mirror_every {
                feed.pool.mirror_tail();
                unmirrored = 0;
            }
            shared.verified.0.store(done, Release);
            if done == warm {
                report.usage_before = thread_usage();
            }
            if done & 0xFFF == 0 {
                feed.service()?;
            }
            idle = 0;
        } else {
            if unmirrored != 0 {
                feed.pool.mirror_tail();
                unmirrored = 0;
            }
            if idle == 0 {
                idle_since = now_ns();
            }
            idle = idle.wrapping_add(1);
            std::hint::spin_loop();
            if idle & 0xF_FFFF == 0 {
                feed.service()?;
                if shared.abort.0.load(Relaxed) {
                    return Err(format!("aborted after {done} records"));
                }
                if now_ns().wrapping_sub(idle_since) > STALL_NS {
                    return Err(format!("no record for 30 s after {done} records"));
                }
            }
        }
    }
    feed.pool.mirror_tail();
    report.usage_after = thread_usage();
    report.records = done;
    report.last_seq = seq;
    report.last_commit_seq = commit_seq;
    report.last_publish_ns = publish_ns;
    Ok(report)
}

// ----- The genuine-miss workload -----

/// An owner program and an account the fixture's transaction does not
/// touch.
const UNSELECTED_OWNER: [u8; 32] = [0x0F; 32];
const UNSELECTED_ACCOUNT: [u8; 32] = [0xF0; 32];

struct WatchReport {
    cpu: i64,
    polls: u64,
    empty: u64,
    inactive: u64,
    usage_before: Usage,
    usage_after: Usage,
}

/// Polls the pool ring, spinning, until the producer's timed phase is over
/// and once more after that: any record, loss or fault fails the run.
fn watch(feed: &mut Feed, shared: &Shared) -> Result<WatchReport, String> {
    let mut report = WatchReport {
        cpu: current_cpu(),
        polls: 0,
        empty: 0,
        inactive: 0,
        usage_before: thread_usage(),
        usage_after: Usage::default(),
    };
    loop {
        // Read first, so that the last poll follows the last call.
        let finished = shared.finished.0.load(Acquire);
        match feed.pool.poll() {
            Ok(FeedPoll::Record(view)) => {
                let header = view.header();
                return Err(format!(
                    "a record was published: kind {}, seq {}, {} bytes, after {} polls",
                    header.kind, header.seq, header.len, report.polls
                ));
            }
            Ok(FeedPoll::Loss(loss)) => return Err(format!("loss on the pool ring: {loss:?}")),
            Ok(FeedPoll::Stale) => return Err("the pool ring went stale".to_string()),
            Ok(FeedPoll::Empty) => report.empty = report.empty.wrapping_add(1),
            Ok(FeedPoll::Inactive) => report.inactive = report.inactive.wrapping_add(1),
            Err(fault) => return Err(format!("pool ring fault: {fault:?}")),
        }
        report.polls = report.polls.wrapping_add(1);
        if finished {
            break;
        }
        if report.polls & 0xF_FFFF == 0 {
            feed.service()?;
            if shared.abort.0.load(Relaxed) {
                return Err(format!("aborted after {} polls", report.polls));
            }
        }
        std::hint::spin_loop();
    }
    report.usage_after = thread_usage();
    Ok(report)
}

// ----- Statistics -----

/// Exact nearest-rank quantile of sorted samples.
fn rank(sorted: &[u32], num: usize, den: usize) -> u32 {
    let rank = (sorted.len() * num).div_ceil(den).max(1);
    sorted[rank - 1]
}

/// Section 10 T1 targets by record size: `(p50, p99)` in nanoseconds.
fn targets(record_bytes: u32) -> (Option<u64>, Option<u64>) {
    match record_bytes {
        2048 => (Some(150), Some(1_000)),
        16_384 => (None, Some(3_000)),
        65_536 => (None, Some(10_000)),
        262_144 => (None, Some(40_000)),
        _ => (None, None),
    }
}

fn margin(target: Option<u64>, measured: u32) -> Value {
    match target {
        Some(target) => json!({
            "target_ns": target,
            "measured_ns": measured,
            "margin_ns": target as i64 - i64::from(measured),
            "met": u64::from(measured) <= target,
        }),
        None => Value::Null,
    }
}

fn file_text(path: &str) -> Value {
    std::fs::read_to_string(path)
        .map(|text| json!(text.trim()))
        .unwrap_or(Value::Null)
}

/// The latency section of a result, from the timed samples (sorted here)
/// and the producer's own sum and maximum: the same keys in the bench and
/// the driver.
fn latency_json(
    samples: &mut [u32],
    max_ns: u64,
    sum_ns: u64,
    sample_overflows: u64,
    clock_pair_ns: u64,
) -> Value {
    samples.sort_unstable();
    let over = |limit: u32| samples.len() - samples.partition_point(|sample| *sample <= limit);
    json!({
        "count": samples.len(),
        "min": samples[0],
        "p50": rank(samples, 1, 2),
        "p90": rank(samples, 9, 10),
        "p99": rank(samples, 99, 100),
        "p99_9": rank(samples, 999, 1000),
        "p99_99": rank(samples, 9999, 10_000),
        "max": max_ns,
        "mean": sum_ns as f64 / samples.len() as f64,
        "over_150ns": over(150),
        "over_1us": over(1_000),
        "sample_overflows": sample_overflows,
        "clock_pair_ns": clock_pair_ns,
        "clock_note": "samples include one clock read pair; not subtracted",
    })
}

/// The median of 100,001 back-to-back clock read pairs on this thread.
fn clock_pair_ns() -> u64 {
    let mut pairs = vec![0u64; 100_001];
    for pair in pairs.iter_mut() {
        let t0 = now_ns();
        let t1 = now_ns();
        *pair = t1.wrapping_sub(t0);
    }
    pairs.sort_unstable();
    pairs[pairs.len() / 2]
}

/// The machine's load and page settings at the end of a run.
fn machine_json() -> Value {
    json!({
        "loadavg": file_text("/proc/loadavg"),
        "thp_enabled": file_text("/sys/kernel/mm/transparent_hugepage/enabled"),
        "thp_shmem": file_text("/sys/kernel/mm/transparent_hugepage/shmem_enabled"),
        // SAFETY: no preconditions.
        "page_size": unsafe { libc::sysconf(libc::_SC_PAGESIZE) },
    })
}
