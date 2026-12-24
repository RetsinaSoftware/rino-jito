//! `CAUGHT_UP` against the real host (design 37.1): this process runs a
//! [`Host`] with its service threads and, over its socket, one attached
//! [`Feed`] without the runner around it.

use {
    super::*,
    crate::{handshake::handshake, socket::Socket},
    mev_api::{
        layout::{FIRST_POOL_RING, LayoutConfig, Limits},
        shm::RunnerRegions,
        wire::{BankEventKind, Framing, KIND_TX_COMMIT},
    },
    mev_host::{Host, HostConfig, Publish, Publisher},
    std::{cell::RefCell, fs, os::unix::fs::DirBuilderExt, path::PathBuf},
};

/// Pool rings of one host. A ring is new to V only once in the life of a
/// host, so each gives one round of claim, commit and freeze.
const POOL: u32 = 500;
/// Records refused for want of a ring, per host.
const REFUSED: u64 = 500;
/// 10,000 rounds and as many refusals over all hosts.
const HOSTS: usize = 20;

struct Dir(PathBuf);

impl Dir {
    fn new(n: usize) -> Self {
        let path = PathBuf::from(format!("/tmp/mev-feed-host-{}-{n}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What the module was told, in order.
enum Told {
    Record(u64),
    /// Records lost for want of a pool ring.
    Refused(u64),
    CaughtUp(u64),
}

/// Offers one record on the publisher's pool ring.
fn offer(publisher: &mut Publisher, marker: u64) -> Publish {
    let mut tap = publisher.tap().unwrap();
    tap.publish(KIND_TX_COMMIT, 32, |body, publish_ns| {
        body[..8].copy_from_slice(&publish_ns.to_le_bytes());
        body[8..16].copy_from_slice(&marker.to_le_bytes());
        Some(32)
    })
}

/// Publishes a record on every fresh pool ring, then has `REFUSED` records
/// refused, each followed by a bank event, which the feed delivers at once.
/// Returns the clock after each of them, read before its event.
fn offers(host: &std::sync::Arc<Host>) -> (Vec<u64>, Vec<u64>) {
    let mut events = host.publisher();
    let mut holders = Vec::new();
    let (mut published, mut refused) = (Vec::new(), Vec::new());
    for n in 0..u64::from(POOL) + REFUSED {
        let mut publisher = host.publisher();
        match offer(&mut publisher, n) {
            Publish::Published { .. } => published.push(monotonic_ns()),
            Publish::NoRing => refused.push(monotonic_ns()),
            other => panic!("{other:?}"),
        }
        // Keeps its ring.
        holders.push(publisher);
        let _ = events.bank_event(BankEventKind::Frozen, n, n, 0, 0);
        // Not in step with the rounds of `mevStatus`.
        std::thread::sleep(std::time::Duration::from_micros(130 + n * 37 % 100));
    }
    (published, refused)
}

#[test]
fn caught_up_never_passes_a_fresh_ring_or_a_refused_record_of_the_real_host() {
    let mut sent = 0;
    for n in 0..HOSTS {
        let dir = Dir::new(n);
        let mut config = HostConfig::new(dir.0.join("mev.sock"));
        config.layout = LayoutConfig {
            feed_ring_count: FIRST_POOL_RING + POOL,
            feed_ring_bytes: 65_536,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 65_536,
        };
        config.limits = Limits {
            max_record_bytes: 4096,
            ..Limits::default()
        };
        let path = config.socket_path.clone();
        let host = Host::new(config).unwrap();
        host.start_service().unwrap();
        host.start_accepting().unwrap();

        let socket = Socket::connect(&path).unwrap();
        let attached = handshake(&socket).unwrap();
        let generation = attached.welcome.generation;
        let regions = RunnerRegions::attach(
            attached.v,
            attached.r,
            &attached.welcome.layout(),
            &attached.welcome.limits(),
            generation,
        )
        .unwrap();
        let control = regions.control().unwrap();
        let k = regions.layout().query_rsp_ring_id();
        let rings = (0..=k)
            .map(|ring_id| Some(regions.take_ring(ring_id).unwrap()))
            .collect();
        let shared = Shared::new(generation);
        let told = RefCell::new(Vec::new());
        let mut feed = Feed::new(
            &control,
            rings,
            k,
            generation,
            |kind, _, _, ring_id, payload: &[u8]| match kind {
                KIND_TX_COMMIT => told.borrow_mut().push(Told::Record(u64::from_le_bytes(
                    payload[8..16].try_into().unwrap(),
                ))),
                KIND_LOSS => {
                    assert_eq!(ring_id, NO_RING_ID);
                    let loss = Loss::parse(payload, Framing::Exact).unwrap();
                    told.borrow_mut().push(Told::Refused(loss.lost));
                }
                KIND_CAUGHT_UP => told.borrow_mut().push(Told::CaughtUp(
                    CaughtUp::parse(payload, Framing::Exact).unwrap().time_ns(),
                )),
                _ => {}
            },
            &shared,
            Idle::Spin,
            0,
        );
        feed.start();
        while !shared.activated() {
            assert_eq!(feed.step(), None);
        }
        let (published, refused) = std::thread::scope(|scope| {
            let offering = scope.spawn(|| {
                while !host.is_active() {
                    std::thread::yield_now();
                }
                offers(&host)
            });
            while !offering.is_finished() {
                assert_eq!(feed.step(), None);
            }
            offering.join().unwrap()
        });
        // Until the last of them is caught up with.
        let end = monotonic_ns();
        while feed.caught_up_ns < end {
            assert_eq!(feed.step(), None);
            assert!(monotonic_ns() < end + 5_000_000_000, "no CAUGHT_UP");
            if !feed.caught_up_owed {
                break;
            }
        }
        drop(feed);
        host.shutdown();

        assert_eq!(published.len(), POOL as usize);
        assert_eq!(refused.len() as u64, REFUSED);
        let mut records = vec![false; published.len()];
        let mut lost = 0;
        for told in told.into_inner() {
            match told {
                Told::Record(marker) => records[marker as usize] = true,
                Told::Refused(count) => lost += count,
                Told::CaughtUp(time_ns) => {
                    sent += 1;
                    for (marker, at_ns) in published.iter().enumerate() {
                        assert!(
                            records[marker] || *at_ns >= time_ns,
                            "host {n}: caught up to {time_ns}, but record {marker}, published {} \
                             ns before, was not delivered",
                            time_ns - at_ns
                        );
                    }
                    let before = refused.iter().filter(|at_ns| **at_ns < time_ns).count() as u64;
                    assert!(
                        lost >= before,
                        "host {n}: caught up to {time_ns}, {before} records were refused before, \
                         {lost} reported"
                    );
                }
            }
        }
        assert!(records.iter().all(|delivered| *delivered));
        assert_eq!(lost, REFUSED);
    }
    // Between the offers too, not only after the last.
    println!("{sent} CAUGHT_UP records");
    assert!(sent > HOSTS * 50, "{sent} CAUGHT_UP records");
}
