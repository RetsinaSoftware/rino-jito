//! A Loom model of the exactly timed range of `src/epoch.rs` (design 26.5.3):
//!
//! ```text
//! RUSTFLAGS='--cfg loom' cargo test --release -p mev-host --test epoch_loom
//! ```
//!
//! The rules are the production ones. This file includes `src/epoch.rs` and
//! only supplies its atomics ([`sync`]). One service thread stores a range,
//! swaps the cell into it and publishes its first epoch, with the production
//! [`Registry::close`]. Two publishers meanwhile land a weighted charge, and
//! one of them then enters and charges once more, with the production
//! [`Private`]. In every schedule explored:
//!
//! - a charge that lands in the range knows it ([`LANDED`]);
//! - a call that reads an epoch of the range at its entry is timed
//!   ([`ENTERED`]);
//! - no weighted charge is in the first window of the range ([`COUNTED`]).
//!
//! The same model must fail when one of the orderings these rest on is taken
//! away, so it can see each of them. The orderings are taken away in [`sync`],
//! not in a copy of the rules. Those failures are of the first two kinds; the
//! third is a check of the result, which no missing ordering reaches first.
//!
//! Not covered:
//!
//! - more preemptions than [`PREEMPTIONS`];
//! - the width of the cells: Loom has no 128-bit atomic, so a cell is a 64-bit
//!   one here, with half the bits for each part;
//! - exchanges that fail although the cell did not change, and the relaxed
//!   reorderings that Loom cannot show;
//! - the release of a ledger, and the lock, the reference counts and the report
//!   of the registry, which are not Loom's.
#![cfg(loom)]
#![allow(clippy::arithmetic_side_effects)]

#[allow(dead_code)]
#[path = "../src/epoch.rs"]
mod epoch;
#[allow(dead_code)]
#[path = "../src/tap_share.rs"]
mod tap_share;

use {
    epoch::{Assessment, Capability, FIRST_EPOCH, Ingress, Ledger, Phase, Private, Registry},
    loom::thread,
    std::{
        cell::Cell,
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering::Relaxed},
        },
    },
    sync::Break,
};

/// The atomics of `src/epoch.rs` in the model.
mod sync {
    use {
        loom::sync::atomic::{self, Ordering},
        std::cell::Cell,
    };

    /// An ordering that is taken away.
    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct Break {
        /// The swap of a cell into its next epoch is `Relaxed`.
        pub swap: bool,
        /// No fence between the load (or the failed exchange) that read the
        /// cell and the read of the range.
        pub cell_fence: bool,
        /// No fence after the load of the published epoch.
        pub entry_fence: bool,
        /// The publication of an epoch is `Relaxed`.
        pub publication: bool,
    }

    std::thread_local! {
        /// Of the model that runs on this thread. Loom runs all threads of a
        /// model on the one that started it.
        pub(crate) static BREAK: Cell<Break> = Cell::new(Break::default());
    }

    #[derive(Clone, Copy)]
    enum Read {
        Cell,
        Epoch,
        Other,
    }

    loom::thread_local! {
        /// What this thread of the model read last.
        static LAST: Cell<Read> = Cell::new(Read::Other);
    }

    fn read(what: Read) {
        LAST.with(|last| last.set(what));
    }

    pub(crate) fn fence(order: Ordering) {
        let broken = BREAK.get();
        let skip = match LAST.with(Cell::get) {
            Read::Cell => broken.cell_fence,
            Read::Epoch => broken.entry_fence,
            Read::Other => false,
        };
        if !skip {
            atomic::fence(order);
        }
    }

    pub(crate) struct AtomicU64 {
        word: atomic::AtomicU64,
        /// The published epoch: the only word that does not start at 0.
        epoch: bool,
    }

    impl AtomicU64 {
        pub(crate) fn new(value: u64) -> Self {
            Self {
                word: atomic::AtomicU64::new(value),
                epoch: value != 0,
            }
        }

        pub(crate) fn load(&self, order: Ordering) -> u64 {
            read(if self.epoch { Read::Epoch } else { Read::Other });
            self.word.load(order)
        }

        pub(crate) fn store(&self, value: u64, order: Ordering) {
            let relaxed = self.epoch && BREAK.get().publication;
            self.word
                .store(value, if relaxed { Ordering::Relaxed } else { order });
        }
    }

    /// A cell: the epoch and the spend must each fit in 32 bits.
    pub(crate) struct AtomicU128(atomic::AtomicU64);

    fn narrow(wide: u128) -> u64 {
        let epoch = u32::try_from(wide >> 64).expect("epoch");
        let spend = u32::try_from(wide & u128::from(u64::MAX)).expect("spend");
        u64::from(epoch) << 32 | u64::from(spend)
    }

    fn widen(narrow: u64) -> u128 {
        u128::from(narrow >> 32) << 64 | u128::from(narrow & u64::from(u32::MAX))
    }

    impl AtomicU128 {
        pub(crate) fn new(value: u128) -> Self {
            Self(atomic::AtomicU64::new(narrow(value)))
        }

        pub(crate) fn is_lock_free() -> bool {
            true
        }

        pub(crate) fn is_always_lock_free() -> bool {
            true
        }

        pub(crate) fn load(&self, order: Ordering) -> u128 {
            read(Read::Cell);
            widen(self.0.load(order))
        }

        pub(crate) fn swap(&self, value: u128, order: Ordering) -> u128 {
            let order = if BREAK.get().swap {
                Ordering::Relaxed
            } else {
                order
            };
            widen(self.0.swap(narrow(value), order))
        }

        pub(crate) fn compare_exchange_weak(
            &self,
            current: u128,
            new: u128,
            success: Ordering,
            failure: Ordering,
        ) -> Result<u128, u128> {
            read(Read::Cell);
            self.0
                .compare_exchange_weak(narrow(current), narrow(new), success, failure)
                .map(widen)
                .map_err(widen)
        }
    }
}

/// The model is explored at this preemption bound only.
const PREEMPTIONS: usize = 3;
/// The first epoch is over the limit, so the range begins two later.
const FROM: u64 = FIRST_EPOCH + 2;
const WINDOW_NS: u64 = 1_000;
/// Of a sampled call: over the limit in any window.
const WEIGHTED: u64 = 1 << 20;
/// Of a timed call: never over it.
const TIMED: u64 = 1;
const PPM: u64 = 500_000;

const LANDED: &str = "a charge landed in the range and did not know";
const ENTERED: &str = "a call entered in the range and was not timed";
const COUNTED: &str = "a weighted charge is in an exactly timed window";

/// How often the publishers met each side of the range.
#[derive(Default)]
struct Seen {
    schedules: AtomicUsize,
    landed_before: AtomicUsize,
    landed_in_range: AtomicUsize,
    entered_before: AtomicUsize,
    entered_in_range: AtomicUsize,
    /// Timed for the range its running sum is in, not yet published.
    entered_ahead: AtomicUsize,
}

fn count(counter: &AtomicUsize) {
    counter.fetch_add(1, Relaxed);
}

/// Closes `epoch`, its windows [`WINDOW_NS`] long.
fn close(registry: &Registry, epoch: u64) -> Assessment {
    let end_ns = epoch * WINDOW_NS;
    let assessment = Cell::new(None);
    let closed = registry
        .close(end_ns, || end_ns, |a| assessment.set(Some(*a)))
        .expect("due");
    assert_eq!(closed.epoch, epoch);
    assessment.get().expect("one ledger")
}

fn land(own: &mut Private, ledger: &Ledger, amount: u64, ingress: Ingress) -> u64 {
    let receipt = own
        .charge_landing(ledger, 0, amount, ingress)
        .expect("a cell");
    assert!(receipt.epoch < FROM || receipt.exact, "{LANDED}");
    receipt.epoch
}

/// A weighted charge of a call that was admitted before the range, and then
/// `calls` more, each admitted as its entry tells.
fn publisher(registry: &Registry, ledger: &Ledger, calls: usize, seen: &Seen) {
    let mut own = Private::default();
    let epoch = land(&mut own, ledger, WEIGHTED, Ingress::Sampled);
    count(if epoch < FROM {
        &seen.landed_before
    } else {
        &seen.landed_in_range
    });
    for _ in 0..calls {
        let entry = registry.epoch();
        let exact = own.enters_exactly(ledger, entry);
        assert!(entry < FROM || exact, "{ENTERED}");
        count(match (entry < FROM, exact) {
            (true, false) => &seen.entered_before,
            (true, true) => &seen.entered_ahead,
            (false, _) => &seen.entered_in_range,
        });
        let (amount, ingress) = if exact {
            (TIMED, Ingress::Timed)
        } else {
            (WEIGHTED, Ingress::Sampled)
        };
        if own.charge_steady(ledger, 0, amount).is_none() {
            land(&mut own, ledger, amount, ingress);
        }
    }
}

fn schedule(seen: &Arc<Seen>) {
    count(&seen.schedules);
    let proof = Capability::detect().lock_free().expect("lock-free");
    let registry = Arc::new(Registry::new(proof, 0, WINDOW_NS, PPM, 0).expect("a registry"));
    let ledger = registry.register(1).expect("a ledger");
    land(&mut Private::default(), &ledger, WEIGHTED, Ingress::Sampled);
    let publishers = [1, 0].map(|calls| {
        let (registry, ledger) = (Arc::clone(&registry), Arc::clone(&ledger));
        let seen = Arc::clone(seen);
        thread::spawn(move || publisher(&registry, &ledger, calls, &seen))
    });

    // The range is stored after the first swap and publication, and before
    // those of its first epoch.
    assert!(close(&registry, FIRST_EPOCH).suspected);
    assert_eq!(close(&registry, FIRST_EPOCH + 1).phase, Phase::Pending);
    assert_eq!(registry.epoch(), FROM);

    for publisher in publishers {
        publisher.join().expect("a publisher");
    }
    let range = close(&registry, FROM);
    assert_eq!(range.phase, Phase::Exact { last: false });
    assert!(range.peak_ns < WEIGHTED && !range.crossed, "{COUNTED}");
}

/// Explores the model without the orderings in `broken`. The failure it ends
/// with, if any.
fn explore(broken: Break) -> (Arc<Seen>, Option<String>) {
    let seen = Arc::new(Seen::default());
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(PREEMPTIONS);
    let model = Arc::clone(&seen);
    sync::BREAK.set(broken);
    let result = catch_unwind(AssertUnwindSafe(|| {
        builder.check(move || schedule(&model));
    }));
    sync::BREAK.set(Break::default());
    let failure = result.err().map(|payload| {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(ToString::to_string))
            .unwrap_or_default()
    });
    println!(
        "{broken:?}: {} schedules at preemption bound {PREEMPTIONS}, {failure:?}",
        seen.schedules.load(Relaxed)
    );
    (seen, failure)
}

#[test]
fn the_range_is_seen_wherever_it_applies() {
    let (seen, failure) = explore(Break::default());
    assert_eq!(failure, None);
    // The schedules explored reach both sides of the range everywhere.
    for (what, counter) in [
        ("landed before", &seen.landed_before),
        ("landed in the range", &seen.landed_in_range),
        ("entered before", &seen.entered_before),
        ("entered in the range", &seen.entered_in_range),
        ("entered ahead of it", &seen.entered_ahead),
    ] {
        let count = counter.load(Relaxed);
        println!("{what}: {count}");
        assert!(count > 0, "{what}");
    }
}

/// Each of these breaks must be seen, and as what it breaks.
#[test]
fn a_missing_ordering_is_seen() {
    let none = Break::default();
    let swap = Break { swap: true, ..none };
    let cell_fence = Break {
        cell_fence: true,
        ..none
    };
    let entry_fence = Break {
        entry_fence: true,
        ..none
    };
    let publication = Break {
        publication: true,
        ..none
    };
    let entry = Break {
        publication: true,
        ..entry_fence
    };
    for (broken, expected) in [
        (swap, LANDED),
        (cell_fence, LANDED),
        (entry_fence, ENTERED),
        (publication, ENTERED),
        (entry, ENTERED),
    ] {
        let (_, failure) = explore(broken);
        assert_eq!(failure.as_deref(), Some(expected), "{broken:?}");
    }
}
