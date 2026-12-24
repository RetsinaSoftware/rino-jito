#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    // Blocks are given as ranges of sequences.
    clippy::single_range_in_vec_init
)]

use {
    crate::{
        read::{ReadError, Reader, Tail, recordings},
        *,
    },
    std::{
        fs,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    },
};

/// A directory of this test alone, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("mev-feed-file-{}-{n}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const ID: u64 = 0xABC;

fn header(segment: u32) -> Header {
    Header {
        file_kind: FILE_RECORDING,
        recording_id: ID,
        segment,
        feed_version: 0x1_0000,
        shred_version: 0x1234,
        generation: 7,
        mono_ns: 1_000,
        real_ns: 2_000,
        identity: [0x1D; 32],
        subscription: vec![1, 2, 3, 4, 5],
    }
}

/// A record whose content follows from `seq`.
fn entry(seq: u64) -> (EntryHead, Vec<u8>) {
    let head = EntryHead {
        entry_type: ENTRY_RECORD,
        kind: 2,
        flags: 0x8001,
        ring: 4,
        seq,
        recv_ns: 5_000 + seq,
    };
    let len = usize::try_from(seq % 23).unwrap();
    (head, vec![seq as u8; len])
}

/// Segments of one block each with the records of the given ranges.
fn write(dir: &Path, segments: &[&[std::ops::Range<u64>]]) {
    let mut index = 0;
    for (segment, blocks) in (0u32..).zip(segments) {
        let mut bytes = header(segment).encode().unwrap();
        for range in *blocks {
            let mut block = Block::new();
            for seq in range.clone() {
                let (head, payload) = entry(seq);
                assert!(block.push(&head, &payload));
            }
            bytes.extend_from_slice(block.seal(index));
            index += 1;
        }
        fs::write(dir.join(segment_name(ID, segment)), bytes).unwrap();
    }
}

/// Every sequence, and the tail.
fn read(dir: &Path) -> Result<(Vec<u64>, Tail), ReadError> {
    let mut reader = Reader::open(dir, ID)?;
    let mut seqs = Vec::new();
    while let Some(found) = reader.next_entry()? {
        let (head, payload) = entry(found.head.seq);
        assert_eq!((found.head, found.payload), (head, &payload[..]));
        // The location leads to the same bytes.
        let location = found.location;
        let file = fs::read(dir.join(segment_name(ID, location.segment))).unwrap();
        let at = usize::try_from(location.offset).unwrap();
        assert_eq!(&file[at..at + location.len as usize], &payload[..]);
        seqs.push(head.seq);
    }
    Ok((seqs, reader.tail().unwrap()))
}

#[test]
fn what_is_written_is_read() {
    let dir = Dir::new();
    write(&dir.0, &[&[0..30, 30..31], &[], &[31..200]]);
    assert_eq!(recordings(&dir.0).unwrap(), [(ID, 3)].into());
    assert_eq!(read(&dir.0).unwrap(), ((0..200).collect(), Tail::Whole));
    let reader = Reader::open(&dir.0, ID).unwrap();
    assert_eq!(reader.header(), &header(0));
}

/// A file of version 1, byte for byte. If this test fails, files that were
/// recorded can no longer be read: change the code, not the bytes.
#[test]
fn version_1_stays_readable() {
    let golden = [
        // Header: magic, version 1, length 120, recording, CRC.
        "4d455646454544000100000078000000",
        "01000000HHHHHHHHbc0a000000000000",
        // Segment 0, feed 1.0, shred version, 0; generation 7; clocks.
        "00000000000001003412000000000000",
        "0700000000000000e803000000000000",
        "d007000000000000",
        // Identity, then the subscription of five bytes.
        "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
        "05000000000000000102030405000000",
        // Block 0: 40 + 64 + 32 bytes, 3 entries, CRC, first time.
        "4d464231880000000000000000000000",
        "03000000BBBBBBBB8913000000000000",
        // Record 1 of ring 4: kind 2, flags 0x8001, one byte.
        "01000000010002000180000004000000",
        "010000000000000089130000000000000100000000000000",
        // A gap on ring 4: 3 records, 2 to 4, nothing reported.
        "20000000020000000000000004000000",
        "02000000000000008a13000000000000",
        "0300000000000000020000000000000004000000000000000000000000000000",
        // Record 0 of ring 4, no payload.
        "00000000010002000180000004000000",
        "00000000000000008813000000000000",
    ]
    .concat()
    .replace("HHHHHHHH", GOLDEN_HEADER_CRC)
    .replace("BBBBBBBB", GOLDEN_BLOCK_CRC);
    let bytes: Vec<u8> = (0..golden.len() / 2)
        .map(|at| u8::from_str_radix(&golden[2 * at..2 * at + 2], 16).unwrap())
        .collect();

    let gap = Gap {
        records: 3,
        first_seq: 2,
        last_seq: 4,
        reported: 0,
    };
    let mut block = Block::new();
    let (head, payload) = entry(1);
    assert!(block.push(&head, &payload));
    let gap_head = EntryHead {
        entry_type: ENTRY_GAP,
        ring: 4,
        seq: 2,
        recv_ns: 5_002,
        ..EntryHead::default()
    };
    assert!(block.push(&gap_head, &gap.encode()));
    let (head, payload) = entry(0);
    assert!(block.push(&head, &payload));
    let mut written = header(0).encode().unwrap();
    written.extend_from_slice(block.seal(0));
    assert_eq!(written, bytes, "what is written today");

    let dir = Dir::new();
    fs::write(dir.0.join("feed-0000000000000abc-000000.mevfeed"), &bytes).unwrap();
    let mut reader = Reader::open(&dir.0, ID).unwrap();
    assert_eq!(reader.header(), &header(0));
    let found = reader.next_entry().unwrap().unwrap();
    assert_eq!((found.head, found.payload), (entry(1).0, &[1u8][..]));
    let found = reader.next_entry().unwrap().unwrap();
    assert_eq!(found.head, gap_head);
    assert_eq!(Gap::parse(found.payload), Some(gap));
    let found = reader.next_entry().unwrap().unwrap();
    assert_eq!((found.head, found.payload), (entry(0).0, &[][..]));
    assert_eq!(reader.next_entry().unwrap(), None);
    assert_eq!(reader.tail(), Some(Tail::Whole));
}

const GOLDEN_HEADER_CRC: &str = "0a9c5728";
const GOLDEN_BLOCK_CRC: &str = "29bc04bc";

/// A writer that was ended at any point: everything up to the last whole
/// block is read.
#[test]
fn a_file_cut_at_any_byte_is_read_to_its_last_whole_block() {
    let dir = Dir::new();
    write(&dir.0, &[&[0..9], &[9..14, 14..20]]);
    let path = dir.0.join(segment_name(ID, 1));
    let whole = fs::read(&path).unwrap();
    let header_len = header(1).encode().unwrap().len();
    let block = |range: std::ops::Range<u64>| {
        BLOCK_HEAD
            + range
                .map(|seq| Block::entry_len(entry(seq).1.len()).unwrap())
                .sum::<usize>()
    };
    let first = header_len + block(9..14);
    assert_eq!(whole.len(), first + block(14..20));
    for len in 0..=whole.len() {
        fs::write(&path, &whole[..len]).unwrap();
        let (last, good) = if len < header_len {
            (9, 0)
        } else if len < first {
            (9, header_len)
        } else if len < whole.len() {
            (14, first)
        } else {
            (20, len)
        };
        let tail = if good == len {
            Tail::Whole
        } else {
            Tail::Cut {
                offset: good as u64,
                bytes: (len - good) as u64,
            }
        };
        assert_eq!(read(&dir.0).unwrap(), ((0..last).collect(), tail), "{len}");
    }
}

/// Every single damaged byte is noticed: in the last block it is a cut,
/// anywhere else an error.
#[test]
fn a_damaged_byte_is_never_read_as_data() {
    let dir = Dir::new();
    write(&dir.0, &[&[0..3], &[3..6]]);
    for segment in 0..2 {
        let path = dir.0.join(segment_name(ID, segment));
        let whole = fs::read(&path).unwrap();
        let header_len = header(segment).encode().unwrap().len();
        for at in 0..whole.len() {
            let mut bytes = whole.clone();
            bytes[at] ^= 0x40;
            fs::write(&path, &bytes).unwrap();
            match read(&dir.0) {
                Ok((seqs, Tail::Cut { offset, .. })) => {
                    assert_eq!(offset, header_len as u64);
                    assert!(segment == 1 && at >= header_len, "segment {segment}, {at}");
                    assert_eq!(seqs, [0, 1, 2]);
                }
                Ok(other) => panic!("segment {segment}, byte {at}: {other:?}"),
                Err(ReadError::Damaged { .. }) => {
                    assert!(segment == 0 && at >= header_len, "segment {segment}, {at}");
                }
                Err(_) => assert!(at < header_len, "segment {segment}, {at}"),
            }
        }
        fs::write(&path, &whole).unwrap();
    }
    assert_eq!(read(&dir.0).unwrap().1, Tail::Whole);
}

/// With a whole block behind it, damage in the last segment is no end.
#[test]
fn damage_in_the_middle_of_the_last_segment_is_an_error() {
    let dir = Dir::new();
    write(&dir.0, &[&[0..3], &[3..6, 6..9, 9..12]]);
    let path = dir.0.join(segment_name(ID, 1));
    let whole = fs::read(&path).unwrap();
    let header_len = header(1).encode().unwrap().len();
    let block = |range: std::ops::Range<u64>| {
        BLOCK_HEAD
            + range
                .map(|seq| Block::entry_len(entry(seq).1.len()).unwrap())
                .sum::<usize>()
    };
    let last = header_len + block(3..6) + block(6..9);
    for at in 0..whole.len() {
        let mut bytes = whole.clone();
        bytes[at] ^= 0x40;
        fs::write(&path, &bytes).unwrap();
        let found = read(&dir.0);
        match &found {
            Err(ReadError::Damaged { .. }) => assert!((header_len..last).contains(&at), "{at}"),
            Err(_) => assert!(at < header_len, "{at}"),
            Ok((seqs, Tail::Cut { offset, .. })) => {
                assert!(at >= last && *offset == last as u64, "{at}");
                assert_eq!(seqs.len(), 9);
            }
            Ok(_) => panic!("{at}: {found:?}"),
        }
    }
}

/// A host that went down leaves more than a killed writer, up to what the
/// writer had not synced. That has a name of its own; what is more than
/// that is damage.
#[test]
fn what_was_not_synced_is_told_apart_from_a_cut() {
    let dir = Dir::new();
    write(&dir.0, &[&[0..3]]);
    let path = dir.0.join(segment_name(ID, 0));
    let whole = fs::read(&path).unwrap();
    let offset = whole.len() as u64;
    let most = SYNC_BYTES + 2 * BLOCK_MAX as u64;
    for (bytes, fill) in [
        (1, 0u8),
        (BLOCK_MAX as u64, 0),
        (BLOCK_MAX as u64 + 1, 0),
        (most, 0x4D),
        (most + 1, 0),
    ] {
        let mut file = whole.clone();
        file.resize(usize::try_from(offset + bytes).unwrap(), fill);
        fs::write(&path, &file).unwrap();
        let found = read(&dir.0);
        if bytes > most {
            assert!(matches!(found, Err(ReadError::Damaged { .. })));
            continue;
        }
        let tail = if bytes <= BLOCK_MAX as u64 {
            Tail::Cut { offset, bytes }
        } else {
            Tail::NotSynced { offset, bytes }
        };
        assert_eq!(found.unwrap(), (vec![0, 1, 2], tail));
    }
}

#[test]
fn a_missing_or_foreign_segment_is_an_error() {
    let dir = Dir::new();
    write(&dir.0, &[&[0..3], &[3..6], &[6..9]]);
    let name = |segment| dir.0.join(segment_name(ID, segment));
    let middle = fs::read(name(1)).unwrap();
    fs::remove_file(name(1)).unwrap();
    assert!(matches!(read(&dir.0), Err(ReadError::Io(path, _)) if path == name(1)));
    // The last one under the name of the missing one.
    fs::copy(name(2), name(1)).unwrap();
    assert!(matches!(read(&dir.0), Err(ReadError::Segment(..))));
    // A whole block that belongs elsewhere.
    let len = header(0).encode().unwrap().len();
    let mut bytes = middle[..len].to_vec();
    bytes.extend_from_slice(&fs::read(name(2)).unwrap()[len..]);
    fs::write(name(1), bytes).unwrap();
    assert!(matches!(read(&dir.0), Err(ReadError::Damaged { .. })));
    fs::write(name(1), middle).unwrap();
    assert_eq!(read(&dir.0).unwrap().1, Tail::Whole);
}

#[test]
fn another_version_is_refused_by_name_and_growth_is_not() {
    let bytes = header(0).encode().unwrap();
    let mut newer = bytes.clone();
    newer[8] = 2;
    assert_eq!(Header::parse(&newer), Err(HeaderError::Version(2)));
    assert_eq!(
        Header::parse(b"something else entirely"),
        Err(HeaderError::Magic)
    );
    assert_eq!(Header::parse(&bytes[..10]), Err(HeaderError::Cut));

    // Fields a later version 1 adds behind the subscription.
    let mut longer = bytes.clone();
    longer.extend_from_slice(&[9; 16]);
    let len = u32::try_from(longer.len()).unwrap();
    longer[12..16].copy_from_slice(&len.to_le_bytes());
    let crc = sum_without(&longer, HEADER_CRC);
    longer[HEADER_CRC..HEADER_CRC + 4].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(Header::parse(&longer), Ok(header(0)));

    // An entry type this build does not know comes through as it is.
    let mut block = Block::new();
    let unknown = EntryHead {
        entry_type: 200,
        ..EntryHead::default()
    };
    assert!(block.push(&unknown, b"later"));
    let (head, payload) = entry(5);
    assert!(block.push(&head, &payload));
    let dir = Dir::new();
    let mut file = longer;
    file.extend_from_slice(block.seal(0));
    fs::write(dir.0.join(segment_name(ID, 0)), file).unwrap();
    let mut reader = Reader::open(&dir.0, ID).unwrap();
    let found = reader.next_entry().unwrap().unwrap();
    assert_eq!((found.head.entry_type, found.payload), (200, &b"later"[..]));
    assert_eq!(reader.next_entry().unwrap().unwrap().head, head);
}

#[test]
fn the_largest_record_fits_a_block_and_nothing_is_allocated() {
    let mut block = Block::new();
    let capacity = block.bytes.capacity();
    let (head, _) = entry(1);
    assert!(block.push(&head, &vec![1; 1 << 20]));
    assert!(!block.push(&head, &vec![2; 1 << 20]));
    assert_eq!((block.entries(), block.records()), (1, 1));
    while block.push(&head, &[3; 8]) {}
    assert!(block.len() <= BLOCK_MAX && BLOCK_MAX - block.len() < 40);
    assert_eq!(block.bytes.capacity(), capacity);
    block.clear();
    assert!(block.is_empty() && block.fits(1 << 20));
    assert!(!block.fits(usize::MAX) && !block.fits(BLOCK_MAX));
}

#[test]
fn payloads_of_the_own_entries() {
    let end = End {
        reason: END_MIN_FREE,
        records: 1,
        dropped: 2,
        unwritten: 3,
    };
    assert_eq!(End::parse(&end.encode()), Some(end));
    assert_eq!(End::parse(&end.encode()[..31]), None);
    let mark = Mark {
        root_slot: 4,
        from_slot: 5,
        keys: 6,
    };
    assert_eq!(Mark::parse(&mark.encode()), Some(mark));
}

#[test]
fn file_names() {
    assert_eq!(
        segment_name(0x1F, 12),
        "feed-000000000000001f-000012.mevfeed"
    );
    assert_eq!(
        parse_segment_name("feed-000000000000001f-000012.mevfeed"),
        Some((0x1F, 12))
    );
    assert_eq!(
        parse_segment_name(&segment_name(u64::MAX, 1_234_567)),
        Some((u64::MAX, 1_234_567))
    );
    for other in [
        "feed-1f-000012.mevfeed",
        "feed-000000000000001f-12.mevfeed",
        "feed-000000000000001F-000012.mevfeed",
        "feed-000000000000001f-000012.mevfeed.gz",
        "",
    ] {
        assert_eq!(parse_segment_name(other), None, "{other}");
    }
}

fn start_account(key: u8, as_of: u64) -> start::Account {
    start::Account {
        key: [key; 32],
        owner: [0xEE; 32],
        lamports: 5,
        as_of,
        data_len: 0,
        at: 0,
        flags: start::ACCOUNT_EXECUTABLE,
    }
}

const START_BANK: start::Bank = start::Bank {
    slot: 100,
    bank_id: 7,
    source: start::SOURCE_RECORDING,
};

/// The accounts of a start file, put together from their parts, and the
/// missing ones.
type Held = (Vec<(start::Account, Vec<u8>)>, Vec<start::Missing>);

fn read_start(path: &Path) -> Result<Held, String> {
    let mut reading = start::Reading::open(path).map_err(|error| error.to_string())?;
    assert_eq!(reading.bank(), START_BANK);
    let (mut accounts, mut missing) = (Vec::<(start::Account, Vec<u8>)>::new(), Vec::new());
    while let Some(item) = reading.next_item().map_err(|error| error.to_string())? {
        match item {
            start::Item::Account {
                account,
                data,
                offset,
            } => {
                let raw = fs::read(path).unwrap();
                let at = usize::try_from(offset).unwrap();
                assert_eq!(&raw[at..at + data.len()], data);
                if account.at == 0 {
                    accounts.push((account, data.to_vec()));
                } else {
                    accounts.last_mut().unwrap().1.extend_from_slice(data);
                }
            }
            start::Item::Missing(one) => missing.push(one),
            start::Item::Unknown => {}
        }
    }
    Ok((accounts, missing))
}

#[test]
fn a_start_file_is_read_as_written() {
    let dir = Dir::new();
    let path = dir.0.join("start");
    let mut writer = start::Writer::create(&path, &header(3), &START_BANK).unwrap();
    // Nothing, a little, and more than one block holds.
    let datas: Vec<Vec<u8>> = [0usize, 5, 3 * BLOCK_MAX]
        .iter()
        .map(|len| (0..*len).map(|n| (n % 251) as u8).collect())
        .collect();
    for (key, data) in (1u8..).zip(&datas) {
        writer.account(&start_account(key, 99), data).unwrap();
    }
    let gone = start::Missing {
        key: [9; 32],
        as_of: 100,
        flags: start::ACCOUNT_STALE,
    };
    writer.missing(&gone).unwrap();
    assert!(!path.exists(), "no name before it is complete");
    let totals = writer.finish().unwrap();
    assert_eq!((totals.accounts, totals.missing), (3, 1));
    let (accounts, missing) = read_start(&path).unwrap();
    assert_eq!(missing, vec![gone]);
    assert_eq!(accounts.len(), 3);
    for ((key, data), (account, read)) in (1u8..).zip(&datas).zip(&accounts) {
        assert_eq!((account.key, account.as_of), ([key; 32], 99));
        assert_eq!(account.data_len, data.len() as u64);
        assert!(read == data);
    }
    let reading = start::Reading::open(&path).unwrap();
    assert_eq!(reading.header().file_kind, FILE_START);
    assert_eq!(reading.header().subscription, header(0).subscription);
    // It is never written over.
    assert!(start::Writer::create(&path, &header(0), &START_BANK).is_err());
}

#[test]
fn a_start_file_that_is_not_whole_is_refused() {
    let dir = Dir::new();
    let path = dir.0.join("start");
    let mut writer = start::Writer::create(&path, &header(0), &START_BANK).unwrap();
    writer.account(&start_account(1, 100), &[1; 100]).unwrap();
    writer.finish().unwrap();
    let whole = fs::read(&path).unwrap();
    for len in (0..whole.len()).step_by(8) {
        fs::write(&path, &whole[..len]).unwrap();
        assert!(read_start(&path).is_err(), "cut at {len}");
    }
    write(&dir.0, &[&[0..1]]);
    let error = read_start(&dir.0.join(segment_name(ID, 0))).unwrap_err();
    assert!(error.contains("another kind"), "{error}");
}

/// The bytes of a start file of version 1, built by hand.
#[test]
fn a_version_1_start_file_stays_readable() {
    let bank = [
        &100u64.to_le_bytes()[..],
        &7u64.to_le_bytes(),
        &1u64.to_le_bytes(),
    ]
    .concat();
    let account = [
        &[1; 32][..],
        &[0xEE; 32],
        &5u64.to_le_bytes(),
        &99u64.to_le_bytes(),
        &3u64.to_le_bytes(),
        &0u64.to_le_bytes(),
        &1u64.to_le_bytes(),
        &[7, 8, 9],
    ]
    .concat();
    let missing = [&[9; 32][..], &100u64.to_le_bytes()].concat();
    let totals = [1u64.to_le_bytes(), 1u64.to_le_bytes()].concat();
    let mut block = Block::new();
    for (entry_type, payload) in [(10, &bank), (11, &account), (12, &missing), (13, &totals)] {
        let head = EntryHead {
            entry_type,
            ..EntryHead::default()
        };
        assert!(block.push(&head, payload));
    }
    let dir = Dir::new();
    let path = dir.0.join("start");
    let mut bytes = Header {
        file_kind: 2,
        ..header(0)
    }
    .encode()
    .unwrap();
    bytes.extend_from_slice(block.seal(0));
    fs::write(&path, bytes).unwrap();
    let (accounts, missing) = read_start(&path).unwrap();
    let expected = start::Account {
        data_len: 3,
        ..start_account(1, 99)
    };
    assert_eq!(accounts, vec![(expected, vec![7, 8, 9])]);
    let expected = start::Missing {
        key: [9; 32],
        as_of: 100,
        flags: 0,
    };
    assert_eq!(missing, vec![expected]);
}

/// The bytes of the two entries with the flag. In the file above the entry
/// of a missing account ends before its flags, which is still read.
#[test]
fn the_flag_of_a_stale_account_stays_where_it_is() {
    let account = start::Account {
        flags: start::ACCOUNT_STALE,
        ..start_account(1, 99)
    };
    let bytes = [
        &[1; 32][..],
        &[0xEE; 32],
        &5u64.to_le_bytes(),
        &99u64.to_le_bytes(),
        &[0; 16],
        &2u64.to_le_bytes(),
    ]
    .concat();
    assert_eq!(account.encode()[..], bytes);
    assert_eq!(start::Account::parse(&bytes), Some((account, &[][..])));
    let missing = start::Missing {
        key: [9; 32],
        as_of: 98,
        flags: start::ACCOUNT_STALE,
    };
    let bytes = [&[9; 32][..], &98u64.to_le_bytes(), &2u64.to_le_bytes()].concat();
    assert_eq!(missing.encode()[..], bytes);
    assert_eq!(start::Missing::parse(&bytes), Some(missing));
}

/// A reader opened while a block is half written, and a writer that goes
/// on: the reader ends where the file did when it was opened.
#[test]
fn a_recording_that_grows_while_it_is_read_is_not_damaged() {
    let dir = Dir::new();
    write(&dir.0, &[&[0..3, 3..6, 6..9]]);
    let path = dir.0.join(segment_name(ID, 0));
    let whole = fs::read(&path).unwrap();
    let first = (0..3)
        .map(|seq| Block::entry_len(entry(seq).1.len()).unwrap())
        .sum::<usize>();
    let offset = header(0).encode().unwrap().len() + BLOCK_HEAD + first;
    // Within the head of the second block, and behind it.
    for part in [8, 40] {
        for then in (offset + part..=whole.len()).step_by(8) {
            fs::write(&path, &whole[..offset + part]).unwrap();
            let mut reader = Reader::open(&dir.0, ID).unwrap();
            fs::write(&path, &whole[..then]).unwrap();
            let mut count = 0;
            while reader.next_entry().unwrap().is_some() {
                count += 1;
            }
            assert_eq!(count, 3);
            let cut = Tail::Cut {
                offset: offset as u64,
                bytes: part as u64,
            };
            assert_eq!(reader.tail(), Some(cut), "{then}");
        }
    }
}

/// The last file has its length and not its first bytes, as after a power
/// loss. What came before it is read.
#[test]
fn a_last_file_of_zeros_is_one_that_was_not_synced() {
    let dir = Dir::new();
    write(&dir.0, &[&[0..3], &[3..6]]);
    let path = dir.0.join(segment_name(ID, 1));
    let whole = fs::read(&path).unwrap();
    for len in [1usize, 8, 16, 100, 4096, 3 << 20] {
        fs::write(&path, vec![0u8; len]).unwrap();
        let (offset, bytes) = (0, len as u64);
        let tail = if len < 16 {
            Tail::Cut { offset, bytes }
        } else {
            Tail::NotSynced { offset, bytes }
        };
        assert_eq!(read(&dir.0).unwrap(), (vec![0, 1, 2], tail), "{len}");
    }
    // With a whole block behind the zeros, entries would be missing.
    let mut hole = whole.clone();
    hole[..header(1).encode().unwrap().len()].fill(0);
    fs::write(&path, &hole).unwrap();
    assert!(matches!(read(&dir.0), Err(ReadError::Header(..))));
    // Only the last file can be like this.
    fs::write(&path, &whole).unwrap();
    fs::write(dir.0.join(segment_name(ID, 0)), [0; 4096]).unwrap();
    assert!(matches!(
        read(&dir.0),
        Err(ReadError::Header(_, HeaderError::Blank))
    ));
}
