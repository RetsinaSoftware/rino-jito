//! The write cursor of a feed ring over real mapped memory.
//!
//! The unit tests of `ring` and `wire` run the cursor over heap words; this
//! test runs it over the shared mappings, through the public endpoints only:
//! the validator's `ValidatorRegion` → `take_ring_producer` → `offer`, and
//! the runner's `RunnerRegions::take_ring` → `poll`, with the two sides on
//! separate mappings of the same memfds.
//!
//! Covered: every scalar width at every fill of the private partial word,
//! refused appends that keep the cursor, appended zeros, the direct account
//! encoder after unaligned prefixes compared byte for byte with the slice
//! encoder, and records that wrap behind a PAD record.
#![cfg(all(target_os = "linux", not(loom)))]
#![allow(clippy::arithmetic_side_effects)]

use mev_api::{
    epoch::FeedPoll,
    layout::{LayoutConfig, Limits},
    ring::ProducerError,
    shm::{
        PageKind, RingProducer, RunnerRegions, RunnerRing, SessionRegion, SessionRingTail,
        ValidatorRegion,
    },
    wire::{
        AccountWrite, FeedPrefix, KIND_ACCOUNT_WRITE, encode_account_write,
        encode_account_write_direct, record_len,
    },
};

const GENERATION: u64 = 1;
const RING: u32 = 0;
const KIND: u16 = 9;

const PREFIX: FeedPrefix = FeedPrefix {
    publish_ns: 0x0102_0304_0506_0708,
    slot: 0x1112_1314_1516_1718,
    bank_id: 0x2122_2324_2526_2728,
    commit_seq: 0x3132_3334_3536_3738,
};

/// One validator region, one session and the runner's attachment, with
/// ring 0 taken on both sides. The regions are kept alive by the caller.
struct Mapped {
    _region: ValidatorRegion,
    _session: SessionRegion,
    _runner: RunnerRegions,
    producer: RingProducer,
    tail: SessionRingTail,
    ring: RunnerRing,
    capacity: u64,
}

fn mapped() -> Mapped {
    let config = LayoutConfig {
        feed_ring_count: 4,
        feed_ring_bytes: 65_536,
        inject_ring_bytes: 32_768,
        query_ring_bytes: 65_536,
    };
    let limits = Limits {
        max_record_bytes: 4096,
        ..Limits::default()
    };
    let region = ValidatorRegion::create(&config, &limits).unwrap();
    let report = region.report();
    if report.page_kind == PageKind::Regular {
        eprintln!(
            "UNSUPPORTED on this host: hugetlb V ({:?}); using regular pages",
            report.huge_error
        );
    }
    let session = region.new_session(GENERATION).unwrap();
    let runner = RunnerRegions::attach(
        region.fd().try_clone_to_owned().unwrap(),
        session.fd().try_clone_to_owned().unwrap(),
        &region.layout().welcome(),
        region.limits(),
        session.generation(),
    )
    .unwrap();
    let producer = region.take_ring_producer(RING).unwrap();
    let tail = session.ring_tail(RING).unwrap();
    let ring = runner.take_ring(RING).unwrap();
    let capacity = region.layout().ring_data(RING).unwrap().1;
    Mapped {
        _region: region,
        _session: session,
        _runner: runner,
        producer,
        tail,
        ring,
        capacity,
    }
}

impl Mapped {
    /// Reads the one record just committed, checks its framing and returns
    /// its payload, then mirrors the tail so the ring never fills.
    fn take_one(&mut self, seq: u64, kind: u16, len: u32) -> Vec<u8> {
        let payload = match self.ring.poll().unwrap() {
            FeedPoll::Record(view) => {
                assert_eq!(view.header().seq, seq);
                assert_eq!(view.header().kind, kind);
                assert_eq!(view.header().len, len);
                view.payload().to_vec()
            }
            other => panic!("seq {seq}: expected a record, got {other:?}"),
        };
        assert!(matches!(self.ring.poll().unwrap(), FeedPoll::Empty));
        self.ring.mirror_tail();
        payload
    }

    fn head(&self) -> u64 {
        self.producer.state().head()
    }
}

/// Bytes that differ from every value the scalar appends store.
fn dirty(count: usize, salt: u8) -> Vec<u8> {
    (0..count)
        .map(|i| 0x80 | ((i as u8).wrapping_mul(7) ^ salt))
        .collect()
}

fn le(value: u64, width: usize) -> Vec<u8> {
    value.to_le_bytes()[..width].to_vec()
}

#[test]
fn scalar_appends_at_every_fill_position_over_mapped_words() {
    let mut m = mapped();
    let mut seq = 0u64;
    for width in [1usize, 2, 4, 8] {
        for fill in 0..8usize {
            let value = 0xF1E2_D3C4_B5A6_9788u64 ^ ((fill as u64) << 3);
            let lead = dirty(fill, width as u8);
            // At most 64 bytes of payload: the appends below cross at least
            // one word boundary from every fill. The committed record is as
            // long as what was written, rounded up, not this maximum.
            let max_len = 80;
            let mut reservation = m.producer.offer(&m.tail, max_len).unwrap();
            reservation.append(&lead).unwrap();
            let scalar = match width {
                1 => reservation.append_u8(value as u8),
                2 => reservation.append_u16(value as u16),
                4 => reservation.append_u32(value as u32),
                _ => reservation.append_u64(value),
            };
            assert_eq!(scalar, Ok(()), "width {width} fill {fill}");
            reservation.append_u16(0xA1B2).unwrap();
            reservation.append_zeros(3).unwrap();
            reservation.append(&[0xC3; 5]).unwrap();
            reservation.append_u64(!value).unwrap();
            let written = fill + width + 2 + 3 + 5 + 8;
            assert_eq!(reservation.written(), written);
            assert_eq!(reservation.commit(KIND, 0), Ok(seq));
            let len = record_len(written).unwrap();
            assert!(len <= max_len);

            let mut expected = lead.clone();
            expected.extend(le(value, width));
            expected.extend(le(0xA1B2, 2));
            expected.extend([0u8; 3]);
            expected.extend([0xC3u8; 5]);
            expected.extend(le(!value, 8));
            expected.resize(len as usize - 16, 0);
            assert_eq!(
                m.take_one(seq, KIND, len),
                expected,
                "width {width} fill {fill}"
            );
            seq += 1;
        }
    }
}

#[test]
fn refused_scalars_keep_the_cursor_over_mapped_words() {
    let mut m = mapped();
    // 16 payload bytes: 11 appended, then only 5 more fit.
    let mut reservation = m.producer.offer(&m.tail, 32).unwrap();
    let lead: Vec<u8> = (1..=11).collect();
    reservation.append(&lead).unwrap();
    assert_eq!(
        reservation.append_u64(u64::MAX),
        Err(ProducerError::BadLength)
    );
    assert_eq!(reservation.written(), 11);
    assert_eq!(
        reservation.append_u64(u64::MAX),
        Err(ProducerError::BadLength)
    );
    assert_eq!(reservation.append_u32(0x0F0E_0D0C), Ok(()));
    assert_eq!(
        reservation.append_u16(u16::MAX),
        Err(ProducerError::BadLength)
    );
    assert_eq!(reservation.written(), 15);
    assert_eq!(reservation.append_u8(0x10), Ok(()));
    assert_eq!(
        reservation.append_u8(u8::MAX),
        Err(ProducerError::BadLength)
    );
    assert_eq!(reservation.append_zeros(1), Err(ProducerError::BadLength));
    assert_eq!(reservation.written(), 16);
    assert_eq!(reservation.commit(KIND, 0), Ok(0));
    assert_eq!(m.take_one(0, KIND, 32), (1..=16).collect::<Vec<u8>>());
}

#[test]
fn direct_account_write_over_mapped_words_matches_the_slice_encoder_and_wraps() {
    let mut m = mapped();
    let mut seq = 0u64;
    let mut wrapped = 0u32;
    let mut round = 0usize;
    // Bodies of a few hundred bytes up to about 1 KiB: enough rounds to go
    // round the 64 KiB ring at least twice, so some records land behind a
    // PAD record, each after a prefix that leaves the cursor unaligned.
    while m.head() <= 2 * m.capacity || wrapped < 2 {
        assert!(round < 4096, "the ring never wrapped twice");
        let prefix_len = [0usize, 1, 3, 5, 7][round % 5];
        let data_len = (round * 37) % 900;
        let prefix = dirty(prefix_len, round as u8);
        let data: Vec<u8> = (0..data_len).map(|i| (i ^ round) as u8).collect();
        let account = AccountWrite {
            pubkey: [round as u8; 32],
            owner: [!(round as u8); 32],
            lamports: round as u64,
            data_len: data_len as u32,
            // Garbage: the encoders must overwrite it.
            copied_len: 0xBAD0_BAD0,
            acct_flags: 0,
            ..AccountWrite::ZERO
        };
        let mut golden = vec![0xA5u8; 2048];
        let body = encode_account_write(&mut golden, &PREFIX, &account, &data).unwrap();
        golden.truncate(body);
        let len = record_len(prefix_len + body).unwrap();

        let mut reservation = m.producer.offer(&m.tail, len).unwrap();
        wrapped += u32::from(reservation.wraps());
        reservation.append(&prefix).unwrap();
        assert_eq!(
            encode_account_write_direct(&mut reservation, &PREFIX, &account, &data),
            Ok(body),
            "round {round}"
        );
        assert_eq!(reservation.written(), prefix_len + body);
        assert_eq!(reservation.commit(KIND_ACCOUNT_WRITE, 0), Ok(seq));

        let mut expected = prefix;
        expected.extend_from_slice(&golden);
        expected.resize(len as usize - 16, 0);
        assert_eq!(
            m.take_one(seq, KIND_ACCOUNT_WRITE, len),
            expected,
            "round {round} prefix {prefix_len} data {data_len}"
        );
        seq += 1;
        round += 1;
    }
    assert!(wrapped >= 2);
    assert_eq!(m.ring.dropped(), 0);
}
