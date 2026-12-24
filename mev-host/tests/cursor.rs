//! Records written through the ring's write cursor, through the host's
//! normal entry points and read back by a real runner. Ring 2 appends the
//! body straight into the ring; a pool ring appends what its slice callback
//! encoded in private memory. A record that is declined, refused by the
//! wire, too long or failed by the ring after its offer was accepted is
//! never published: it is one counted loss (design 26.2), which the runner
//! reports as a sequence gap on that ring, and the next record published
//! over the ring words it touched is exact.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use {
    common::*,
    mev_api::{
        layout::RING_STANDALONE_STORES,
        ring::{KIND_PAD, ProducerError},
        wire::{
            ACCT_MISSING, AccountWrite, DirectError, FeedPrefix, KIND_ACCOUNT_WRITE,
            KIND_TX_COMMIT, WireError, encode_account_write, encode_account_write_direct,
            record_len,
        },
    },
    mev_host::{FeedReservation, Host, Publish, Publisher, StandaloneOutcome},
    std::sync::Arc,
};

/// The 16-byte ring record header.
const HEADER: usize = 16;

/// A host whose status clock stands still and that has no status source, an
/// attached runner and one publisher: nothing but the test publishes.
fn rig() -> (TestDir, Arc<Host>, Runner, Publisher) {
    let dir = TestDir::new();
    let mut config = config(&dir);
    manual_clock(&mut config);
    let host = start(config);
    let runner = attach(&host, &dir.socket());
    let publisher = host.publisher();
    (dir, host, runner, publisher)
}

/// `[published, bytes, records refused before an offer was accepted (ring
/// full, no ring, stale), wake steps that found the runner parked]`.
fn counts(host: &Host) -> [u64; 4] {
    let totals = host.status().totals;
    [
        totals.published,
        totals.bytes,
        totals.dropped_ring_full + totals.dropped_no_ring + totals.stale,
        totals.wakes + totals.wakes_deferred,
    ]
}

/// `[cancelled, failed]`: records lost after their offer was accepted.
fn lost(host: &Host) -> [u64; 2] {
    let totals = host.status().totals;
    [totals.post_offer_cancelled, totals.post_offer_failed]
}

fn prefix(publish_ns: u64) -> FeedPrefix {
    FeedPrefix {
        publish_ns,
        slot: 7,
        bank_id: 9,
        commit_seq: 11,
    }
}

/// An account whose `data_len` data bytes are all copied.
fn account(tag: u8, data_len: usize) -> AccountWrite {
    AccountWrite {
        pubkey: [tag; 32],
        owner: [tag + 1; 32],
        lamports: 1_000,
        data_len: data_len as u32,
        ..AccountWrite::ZERO
    }
}

/// Exact `ACCOUNT_WRITE` body length for `data_len` copied bytes.
fn body_len(data_len: usize) -> usize {
    FeedPrefix::SIZE + AccountWrite::encoded_len(data_len).unwrap()
}

/// One record offered on ring 2 by a standalone store of one account.
fn ring2<F>(publisher: &mut Publisher, max_body: usize, fill: F) -> Publish
where
    F: FnOnce(&mut FeedReservation<'_>, u64) -> Result<(), DirectError>,
{
    ring2_kind(publisher, KIND_ACCOUNT_WRITE, max_body, fill)
}

/// [`ring2`], committed as `kind`.
fn ring2_kind<F>(publisher: &mut Publisher, kind: u16, max_body: usize, fill: F) -> Publish
where
    F: FnOnce(&mut FeedReservation<'_>, u64) -> Result<(), DirectError>,
{
    let mut published = None;
    let outcome = publisher.standalone().unwrap().publish(1, |batch| {
        published = Some(batch.publish(kind, max_body, fill));
    });
    assert!(matches!(outcome, StandaloneOutcome::Locked { .. }));
    published.unwrap()
}

/// Publishes a valid account directly, offered exactly its length. Returns
/// its ring sequence and the record the consumer must see: the slice
/// encoder's private image, then zero bytes up to the record length.
fn publish_account(publisher: &mut Publisher, tag: u8, data_len: usize) -> (u64, Item) {
    let (account, data) = (account(tag, data_len), vec![tag | 0x80; data_len]);
    let mut stamp = 0;
    let outcome = ring2(publisher, body_len(data_len), |record, publish_ns| {
        stamp = publish_ns;
        encode_account_write_direct(record, &prefix(publish_ns), &account, &data).map(|_| ())
    });
    let Publish::Published { seq } = outcome else {
        panic!("{outcome:?}")
    };
    let mut payload = vec![0xC3; 4096];
    let len = encode_account_write(&mut payload, &prefix(stamp), &account, &data).unwrap();
    assert_eq!(len, body_len(data_len));
    payload.truncate(len);
    payload.resize(record_len(len).unwrap() as usize - HEADER, 0);
    (seq, record(KIND_ACCOUNT_WRITE, seq, payload))
}

fn record(kind: u16, seq: u64, payload: Vec<u8>) -> Item {
    Item::Record { kind, seq, payload }
}

/// One record offered on this thread's pool ring through a slice callback,
/// which must be handed exactly `max_body` zero bytes.
fn tap_publish<F>(publisher: &mut Publisher, max_body: usize, fill: F) -> Publish
where
    F: FnOnce(&mut [u8]) -> Option<usize>,
{
    let mut tap = publisher.tap().unwrap();
    tap.publish(KIND_TX_COMMIT, max_body, |body, _| {
        assert_eq!(body.len(), max_body);
        assert!(body.iter().all(|byte| *byte == 0), "a dirty body");
        fill(body)
    })
}

/// The direct `ACCOUNT_WRITE` is the private encoding, zero padded, and is
/// counted at its header length. The bound of a direct body is the logical
/// `max_body`: at 121 bytes (a reservation of 128) 121 bytes publish, 122
/// and 128 fit the reservation but not the offer, 129 are refused by the
/// reservation. All three are the one over-offer outcome, `Failed`, as is
/// an explicit `NoSpace`. Each record lost after its offer uses one
/// sequence and one wire drop and is counted by cause; an empty ring shows
/// them as one trailing gap. An offer the ring cannot carry loses nothing.
#[test]
fn a_direct_record_is_the_private_encoding_within_the_logical_bound() {
    const MAX_BODY: usize = 121;
    let (_dir, host, runner, mut publisher) = rig();
    let mut ring = runner.ring(RING_STANDALONE_STORES);

    // Record padding only (120 -> 128), none (128), body and record padding
    // (133 -> 136 -> 144).
    let (first_seq, _) = publish_account(&mut publisher, 1, 0);
    drain(&mut ring);
    for (index, data_len) in [0usize, 8, 13].into_iter().enumerate() {
        let (seq, expected) = publish_account(&mut publisher, 2, data_len);
        assert_eq!(seq, first_seq + 1 + index as u64);
        assert_eq!(drain(&mut ring), [expected], "{data_len}");
    }
    assert_eq!(counts(&host), [4, 144 + 144 + 144 + 160, 0, 0]);

    let filler = [0xA5u8; 160];
    for (len, fits, published) in [
        (121, true, true),
        (122, true, false),
        (128, true, false),
        (129, false, false),
    ] {
        let outcome = ring2(&mut publisher, MAX_BODY, |record, _| {
            let result = record.append(&filler[..len]);
            assert_eq!(result.is_ok(), fits, "{len}");
            assert_eq!(record.written(), if fits { len } else { 0 }, "{len}");
            result.map_err(DirectError::Ring)
        });
        if published {
            let mut payload = filler[..len].to_vec();
            payload.resize(128, 0);
            let seq = first_seq + 4;
            assert_eq!(outcome, Publish::Published { seq });
            assert_eq!(drain(&mut ring), [record(KIND_ACCOUNT_WRITE, seq, payload)]);
        } else {
            assert_eq!(outcome, Publish::Failed, "{len}");
        }
    }
    // The exact bound again, with an explicit error instead of an append
    // too many: "output too small" is the over-offer, every other wire
    // error is a refused value.
    for (error, expected) in [
        (WireError::NoSpace, Publish::Failed),
        (WireError::TooLong, Publish::Cancelled),
        (WireError::Length, Publish::Cancelled),
        (WireError::Flags, Publish::Cancelled),
    ] {
        let outcome = ring2(&mut publisher, MAX_BODY, |record, _| {
            record
                .append(&filler[..MAX_BODY])
                .map_err(DirectError::Ring)?;
            Err(DirectError::Wire(error))
        });
        assert_eq!(outcome, expected, "{error:?}");
    }
    // A valid account offered room for no data: the encoder's own overflow.
    let outcome = ring2(&mut publisher, body_len(0), |record, publish_ns| {
        let result =
            encode_account_write_direct(record, &prefix(publish_ns), &account(3, 64), &[3; 64]);
        assert_eq!(result, Err(DirectError::Ring(ProducerError::BadLength)));
        result.map(|_| ())
    });
    assert_eq!(outcome, Publish::Failed);
    // An offer the ring cannot carry is refused before `fill` runs.
    let oversize = host.max_feed_body() + 1;
    let outcome = ring2(&mut publisher, oversize, |_, _| panic!("filled"));
    assert_eq!(outcome, Publish::TooLarge);
    // Three refused values; three over-offers, the explicit `NoSpace` and
    // the encoder's overflow. Nothing else was counted or charged.
    assert_eq!(lost(&host), [3, 5]);
    assert_eq!(ring.dropped(), 8);
    assert_eq!(drain(&mut ring), [Item::Loss { lost: 8 }]);
    assert_eq!(counts(&host), [5, 592 + 144, 0, 0]);

    // Each loss used one sequence, and the words are the next record's.
    let (seq, expected) = publish_account(&mut publisher, 4, 0);
    assert_eq!(seq, first_seq + 5 + 8);
    assert_eq!(drain(&mut ring), [expected]);
    assert_eq!(lost(&host), [3, 5]);
    drop(publisher);
    host.shutdown();
}

/// A real wire refusal after bytes were appended to the reservation:
/// `ACCT_MISSING` is not a standalone write, and both encoders refuse it.
/// The fill appends its own bytes first, so the ring words are dirty
/// whatever the refusing encoder leaves of its own. Nothing is published
/// or charged; each refusal is one cancelled loss with its own sequence
/// and wake step. A shorter valid record over the same words is exact and
/// follows the gap, which the consumer reports before it.
#[test]
fn a_wire_refusal_after_appended_bytes_is_one_counted_loss_and_wake() {
    let (_dir, host, runner, mut publisher) = rig();
    let mut ring = runner.ring(RING_STANDALONE_STORES);
    let refused = AccountWrite {
        acct_flags: ACCT_MISSING,
        ..account(9, 0)
    };
    let mut private = [0u8; 256];
    assert_eq!(
        encode_account_write(&mut private, &prefix(u64::MAX), &refused, &[]),
        Err(WireError::Flags)
    );

    let (first_seq, expected) = publish_account(&mut publisher, 1, 13);
    assert_eq!(drain(&mut ring), [expected]);
    // From here every wake step is counted. The status service has seen
    // the parked runner before the counts are taken, and with a stopped
    // clock, no status source and no new pool ring it publishes nothing.
    runner.set_parked(true);
    let ticks = host.status().status_ticks;
    wait_until("status rounds", || host.status().status_ticks >= ticks + 2);
    let before = counts(&host);

    for dirty in [FeedPrefix::SIZE, 200] {
        let outcome = ring2(&mut publisher, 256, |record, publish_ns| {
            record
                .append(&[0xFF; 200][..dirty])
                .map_err(DirectError::Ring)?;
            assert_eq!(record.written(), dirty);
            let result = encode_account_write_direct(record, &prefix(publish_ns), &refused, &[]);
            assert_eq!(result, Err(DirectError::Wire(WireError::Flags)));
            result.map(|_| ())
        });
        assert_eq!(outcome, Publish::Cancelled, "{dirty}");
    }
    let [published, bytes, losses, wakes] = before;
    assert_eq!(counts(&host), [published, bytes, losses, wakes + 2]);
    assert_eq!(lost(&host), [2, 0]);
    assert_eq!(ring.dropped(), 2);

    // Not read in between: the gap is in front of the next record.
    let (seq, expected) = publish_account(&mut publisher, 2, 0);
    assert_eq!(seq, first_seq + 3);
    assert_eq!(drain(&mut ring), [Item::Loss { lost: 2 }, expected]);
    assert_eq!(
        counts(&host),
        [published + 1, bytes + 144, losses, wakes + 3]
    );
    assert_eq!(lost(&host), [2, 0]);
    drop(publisher);
    host.shutdown();
}

/// The slice callback of a pool ring always sees `max_body` zero bytes,
/// whatever a cancelled, failed or longer call left in the private buffer.
/// `None` cancels; a length above `max_body` fails, also inside the 16-byte
/// rounding, under the same name as a direct body longer than its offer;
/// exactly the returned bytes are published, zero padded. The four lost
/// records are all a freshly claimed ring of this session ever carried:
/// its consumer still reports them, and the first record follows them.
#[test]
fn a_slice_fill_is_zeroed_bounded_and_published_at_its_returned_length() {
    const MAX_BODY: usize = 200;
    let (_dir, host, runner, mut publisher) = rig();

    // Each of these leaves the whole private body dirty.
    for (max_body, returned, outcome) in [
        (MAX_BODY, None, Publish::Cancelled),
        (MAX_BODY, Some(MAX_BODY + 1), Publish::Failed),
        (MAX_BODY, Some(usize::MAX), Publish::Failed),
        (21, Some(22), Publish::Failed),
    ] {
        let got = tap_publish(&mut publisher, max_body, |body| {
            body.fill(0xEE);
            returned
        });
        assert_eq!(got, outcome, "{max_body} {returned:?}");
    }
    let mut ring = runner.ring(publisher.ring_id().unwrap());
    assert_eq!(lost(&host), [1, 3]);
    assert_eq!(ring.dropped(), 4);
    assert_eq!(drain(&mut ring), [Item::Loss { lost: 4 }]);
    assert_eq!(counts(&host), [0, 0, 0, 0]);

    // Shorter than the dirty body: 5 bytes written, 21 returned, and more
    // written past the returned length.
    let short = tap_publish(&mut publisher, MAX_BODY, |body| {
        body[..5].copy_from_slice(&[1, 2, 3, 4, 5]);
        body[21..].fill(0xDD);
        Some(21)
    });
    let Publish::Published { seq } = short else {
        panic!("{short:?}")
    };
    assert_eq!(seq, 4);
    let mut payload = vec![0u8; 32];
    payload[..5].copy_from_slice(&[1, 2, 3, 4, 5]);
    assert_eq!(drain(&mut ring), [record(KIND_TX_COMMIT, seq, payload)]);

    // The whole offer.
    let whole = tap_publish(&mut publisher, MAX_BODY, |body| {
        body.fill(0x77);
        Some(MAX_BODY)
    });
    assert_eq!(whole, Publish::Published { seq: seq + 1 });
    let mut payload = vec![0x77u8; MAX_BODY];
    payload.resize(208, 0);
    assert_eq!(drain(&mut ring), [record(KIND_TX_COMMIT, seq + 1, payload)]);
    assert_eq!(counts(&host), [2, 48 + 224, 0, 0]);
    assert_eq!(host.status().totals.max_record, 224);
    drop(publisher);
    host.shutdown();
}

/// A ring store error reported by `fill` and a commit the ring refuses
/// (`KIND_PAD`, on ring 2 and on a pool ring) are failed losses: one
/// sequence and one wire drop each, nothing published or charged, and the
/// next record on the ring follows the gap exactly. The store error is the
/// one `fill` reports; the ring's own refusals are tested in `mev-api`.
#[test]
fn a_store_error_and_a_refused_commit_are_failed_losses_on_both_rings() {
    let (_dir, host, runner, mut publisher) = rig();
    let mut ring = runner.ring(RING_STANDALONE_STORES);
    let (first_seq, expected) = publish_account(&mut publisher, 1, 0);
    assert_eq!(drain(&mut ring), [expected]);

    let outcome = ring2(&mut publisher, 64, |record, _| {
        record.append(&[0xEE; 40]).map_err(DirectError::Ring)?;
        Err(DirectError::Ring(ProducerError::Backing))
    });
    assert_eq!(outcome, Publish::Failed);
    let outcome = ring2_kind(&mut publisher, KIND_PAD, 64, |record, _| {
        record.append(&[0xEE; 64]).map_err(DirectError::Ring)
    });
    assert_eq!(outcome, Publish::Failed);
    assert_eq!(lost(&host), [0, 2]);
    assert_eq!(ring.dropped(), 2);
    let (seq, expected) = publish_account(&mut publisher, 2, 0);
    assert_eq!(seq, first_seq + 3);
    assert_eq!(drain(&mut ring), [Item::Loss { lost: 2 }, expected]);

    let pad = publisher.tap().unwrap().publish(KIND_PAD, 32, |body, _| {
        body.fill(7);
        Some(32)
    });
    assert_eq!(pad, Publish::Failed);
    let next = tap_publish(&mut publisher, 32, |body| {
        body.fill(7);
        Some(32)
    });
    assert_eq!(next, Publish::Published { seq: 1 });
    let mut pool = runner.ring(publisher.ring_id().unwrap());
    assert_eq!(pool.dropped(), 1);
    assert_eq!(
        drain(&mut pool),
        [
            Item::Loss { lost: 1 },
            record(KIND_TX_COMMIT, 1, vec![7; 32])
        ]
    );
    assert_eq!(lost(&host), [0, 3]);
    assert_eq!(counts(&host), [3, 144 + 144 + 48, 0, 0]);

    // A store the filter selects nothing of offers nothing: ring 2 is not
    // touched and nothing is lost.
    let outcome = publisher
        .standalone()
        .unwrap()
        .publish(0, |_| panic!("published"));
    assert!(matches!(outcome, StandaloneOutcome::Locked { .. }));
    assert_eq!(lost(&host), [0, 3]);
    assert_eq!(counts(&host), [3, 144 + 144 + 48, 0, 0]);
    assert_eq!(ring.dropped(), 2);
    assert!(drain(&mut ring).is_empty());
    drop(publisher);
    host.shutdown();
}

/// What comes before the offer is accepted keeps its own name and count:
/// a full ring is the ring's drop, refused before `fill` runs, and is not
/// a post-offer loss. The ring's wire drop count is the sum of both, and
/// the consumer sees them as one gap behind the records.
#[test]
fn a_full_ring_stays_a_ring_full_loss_and_the_wire_count_is_the_sum() {
    const BODY: usize = 2000;
    let (_dir, host, runner, mut publisher) = rig();
    let mut ring = runner.ring(RING_STANDALONE_STORES);
    let mut published = 0;
    loop {
        let outcome = ring2(&mut publisher, BODY, |record, _| {
            record.append_zeros(BODY).map_err(DirectError::Ring)
        });
        match outcome {
            Publish::Published { .. } => published += 1,
            Publish::RingFull => break,
            other => panic!("{other:?}"),
        }
    }
    let outcome = ring2(&mut publisher, BODY, |_, _| panic!("filled"));
    assert_eq!(outcome, Publish::RingFull);
    assert_eq!(host.status().totals.dropped_ring_full, 2);
    assert_eq!(lost(&host), [0, 0]);
    // A short record still fits, and is refused by its own `fill`.
    let outcome = ring2(&mut publisher, 64, |_, _| {
        Err(DirectError::Wire(WireError::Flags))
    });
    assert_eq!(outcome, Publish::Cancelled);
    assert_eq!(host.status().totals.dropped_ring_full, 2);
    assert_eq!(lost(&host), [1, 0]);
    assert_eq!(ring.dropped(), 3);

    let items = drain(&mut ring);
    assert_eq!(items.len(), published + 1);
    assert_eq!(items.last(), Some(&Item::Loss { lost: 3 }));
    assert_eq!(counts(&host)[0], published as u64);
    drop(publisher);
    host.shutdown();
}
