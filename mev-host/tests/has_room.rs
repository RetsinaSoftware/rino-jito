//! `Tap::has_room`: says before a publish whether the record fits, and
//! leaves everything as it is.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use {
    common::{Item, POOL_RING, Runner, TestDir, attach, config, drain, layout, limits, start},
    mev_api::{epoch::FeedPoll, shm::RunnerRing, wire::KIND_TX_COMMIT},
    mev_host::{Host, Publish, Publisher},
    std::sync::Arc,
};

const HEADER: usize = 16;

struct Fixture {
    publisher: Publisher,
    ring: RunnerRing,
    _runner: Runner,
    host: Arc<Host>,
    dir: TestDir,
}

impl Fixture {
    /// Attached, with one record on the ring: before it nobody knows.
    fn new() -> Self {
        let dir = TestDir::new();
        let host = start(config(&dir));
        let runner = attach(&host, &dir.socket());
        let ring = runner.ring(POOL_RING);
        let mut fixture = Self {
            publisher: host.publisher(),
            ring,
            _runner: runner,
            host,
            dir,
        };
        assert_eq!(fixture.has_room(HEADER), None);
        assert_eq!(fixture.publisher.ring_id(), None, "it claims no ring");
        assert!(fixture.publish(HEADER));
        fixture
    }

    fn has_room(&mut self, body: usize) -> Option<bool> {
        self.publisher.tap().unwrap().has_room(body)
    }

    /// Whether the ring took it.
    fn publish(&mut self, body: usize) -> bool {
        let outcome = self
            .publisher
            .tap()
            .unwrap()
            .publish(KIND_TX_COMMIT, body, |out, _| Some(out.len()));
        match outcome {
            Publish::Published { .. } => true,
            Publish::RingFull => false,
            other => panic!("{other:?}"),
        }
    }

    /// Takes up to `count` records and reports how far it read.
    fn take(&mut self, count: usize) {
        for _ in 0..count {
            match self.ring.poll().unwrap() {
                FeedPoll::Record(_) => {}
                FeedPoll::Empty => break,
                other => panic!("{other:?}"),
            }
        }
        self.ring.mirror_tail();
    }
}

/// Fills the ring to the last byte: a yes for a record that fits exactly,
/// a no for one step more, and the publish agrees with both.
#[test]
fn an_exact_fit_and_a_full_ring() {
    let mut fixture = Fixture::new();
    fixture.take(1);
    let capacity = usize::try_from(layout().feed_ring_bytes).unwrap();
    // One record of 32 bytes was taken, so the ring is empty and its end is
    // 32 bytes less than a whole turn away.
    let mut left = capacity - 32;
    let step = 4096;
    while left > step + 64 {
        assert_eq!(fixture.has_room(step - HEADER), Some(true));
        assert!(fixture.publish(step - HEADER));
        left -= step;
    }
    // Up to the end of the ring, then around it into the 32 bytes that were
    // read: both fit exactly.
    for (fits, too_long) in [(left, left + 16), (32, 48)] {
        assert_eq!(fixture.has_room(fits - HEADER), Some(true));
        assert_eq!(fixture.has_room(too_long - HEADER), Some(false));
        assert!(fixture.publish(fits - HEADER));
    }
    // Full, and asking does not count as a drop.
    for _ in 0..10 {
        assert_eq!(fixture.has_room(0), Some(false));
    }
    assert_eq!(fixture.host.status().totals.dropped_ring_full, 0);
    let items = drain(&mut fixture.ring);
    for (item, expected) in items.iter().zip(1u64..) {
        assert!(matches!(item, Item::Record { seq, .. } if *seq == expected));
    }
    assert_eq!(fixture.has_room(0), Some(true));
    // Longer than any record may be.
    let max = usize::try_from(limits().max_record_bytes).unwrap() - HEADER;
    assert_eq!(fixture.has_room(max), Some(true));
    assert_eq!(fixture.has_room(max + 1), Some(false));
    assert_eq!(fixture.has_room(usize::MAX), Some(false));
    drop(fixture.publisher);
    fixture.host.shutdown();
}

/// Records of all sizes, many times around the ring with a reader that
/// takes some now and then: the answer is always what the publish then
/// finds, the jump over the end of the ring included.
#[test]
fn the_answer_is_what_the_publish_finds() {
    let mut fixture = Fixture::new();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % below).unwrap()
    };
    let (mut yes, mut no) = (0u64, 0u64);
    for _ in 0..20_000 {
        let body = random(4081);
        let fits = fixture.has_room(body).unwrap();
        // Asked twice: the first answer changed nothing.
        assert_eq!(fixture.has_room(body), Some(fits));
        if fits {
            yes += 1;
            assert!(fixture.publish(body), "{body} bytes after a yes");
        } else {
            no += 1;
            assert!(!fixture.publish(body), "{body} bytes after a no");
        }
        if random(4) == 0 {
            let count = random(8);
            // A loss of the refused ones is in the ring's sequence.
            for _ in 0..count {
                match fixture.ring.poll().unwrap() {
                    FeedPoll::Record(_) | FeedPoll::Loss(_) => {}
                    FeedPoll::Empty => break,
                    other => panic!("{other:?}"),
                }
            }
            fixture.ring.mirror_tail();
        }
    }
    assert!(yes > 5_000 && no > 1_000, "{yes} {no}");
    assert_eq!(fixture.host.status().totals.dropped_ring_full, no);
    drop(fixture.publisher);
    fixture.host.shutdown();
}

/// A new session starts with an empty ring of its own, which the first
/// publish enters: until then there is no answer about the old one.
#[test]
fn a_new_session_has_no_answer_before_its_first_publish() {
    let mut fixture = Fixture::new();
    while fixture.publish(4000) {}
    assert_eq!(fixture.has_room(4000), Some(false));
    let path = fixture.dir.socket();
    let second = attach(&fixture.host, &path);
    assert_eq!(fixture.has_room(4000), None);
    assert!(fixture.publish(4000));
    assert_eq!(fixture.has_room(4000), Some(true));
    drop(fixture.publisher);
    drop(second);
    fixture.host.shutdown();
}
