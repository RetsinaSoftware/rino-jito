//! Why a session ends, and the request to end one for a budget.
//!
//! [`End`] is what the session thread books, logs and tells the runner. A
//! budget end always carries its [`BudgetCause`]; the wire has one code for
//! all of them.
//!
//! [`BudgetRequests`] belong to their session. A request therefore never
//! reaches a successor, and one posted to a session that was replaced goes
//! away with it. Each cause has a request of its own and none waits for
//! another. Posting takes no lock, allocates nothing and never waits, so a
//! publisher may do it inside a tap. Among publishers, only one that posts
//! touches anything here: a tap within its budget does not.

use {
    crate::{
        filter::FilterError,
        stats::{DETACH_DISCONNECT, DETACH_GOODBYE},
    },
    mev_api::control::DetachReason,
    std::{
        fmt,
        sync::atomic::{
            AtomicBool, AtomicU64,
            Ordering::{Acquire, Relaxed, Release, SeqCst},
        },
    },
};

/// Which limit a budget end is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BudgetCause {
    /// The last five closed windows of a publishing thread, or of a cell
    /// with service windows, were over the tap share (design 26.5.2). Those
    /// of a cell were timed exactly, or count as empty (design 26.5.3).
    /// `observed_ppm` is the share of the five, rounded down, so it can
    /// equal the limit. With service windows it is `u64::MAX` if it does
    /// not fit.
    TapShare { observed_ppm: u64 },
    /// A wake detector of `mevStatus`.
    WakeLimits,
    /// The table of a Subscribe's keys could not be built.
    SubscriptionKeys(FilterError),
}

/// How a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// The peer closed the connection without a Goodbye.
    Disconnected,
    Goodbye,
    Replaced,
    Watchdog,
    Protocol,
    Administrative,
    Budget(BudgetCause),
    Shutdown,
}

impl End {
    /// What the runner is told; `None`: it is gone or asked for the end.
    pub(crate) fn wire(self) -> Option<DetachReason> {
        match self {
            Self::Disconnected | Self::Goodbye => None,
            Self::Replaced => Some(DetachReason::Replaced),
            Self::Watchdog => Some(DetachReason::WatchdogTimeout),
            Self::Protocol => Some(DetachReason::ProtocolFault),
            Self::Administrative => Some(DetachReason::Administrative),
            Self::Budget(_) => Some(DetachReason::Budget),
            Self::Shutdown => Some(DetachReason::Shutdown),
        }
    }

    /// Index in the detach counters: the wire code, or one of the two ends
    /// that have none.
    pub(crate) fn index(self) -> usize {
        match (self, self.wire()) {
            (Self::Goodbye, _) => DETACH_GOODBYE,
            (_, None) => DETACH_DISCONNECT,
            (_, Some(reason)) => usize::try_from(reason.to_wire()).unwrap_or(DETACH_DISCONNECT),
        }
    }

    /// What the operator line says behind the index: the cause of a budget
    /// end, with the configured share `limit_ppm`, and nothing otherwise.
    pub(crate) fn detail(self, limit_ppm: u64) -> Detail {
        Detail {
            end: self,
            limit_ppm,
        }
    }
}

/// See [`End::detail`].
pub(crate) struct Detail {
    end: End,
    limit_ppm: u64,
}

impl fmt::Display for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let End::Budget(cause) = self.end else {
            return Ok(());
        };
        match cause {
            BudgetCause::TapShare { observed_ppm } => write!(
                f,
                ", cause tap_share: measured {observed_ppm} ppm, limit {} ppm",
                self.limit_ppm
            ),
            BudgetCause::WakeLimits => f.write_str(", cause wake_limits"),
            BudgetCause::SubscriptionKeys(FilterError::ProbeLimit) => f.write_str(
                ", cause subscription_keys: the keys could not be placed within the probe limit",
            ),
            BudgetCause::SubscriptionKeys(FilterError::Alloc) => {
                f.write_str(", cause subscription_keys: the key table could not be allocated")
            }
        }
    }
}

/// `measured_ppm` before a stock crossing is recorded. No stock share reads
/// so: a window is at least a second (checked by [`crate::Host::new`]), so
/// the largest, of five with `u64::MAX` ns each, is `u64::MAX / 1000`.
const NO_SHARE: u64 = u64::MAX;

/// A session's budget requests, one for each cause. A request is the
/// session's generation, stored once everything else about it is there; 0,
/// like any other generation, is no request. They are never withdrawn: the
/// session ends for one of them, or for something else.
#[derive(Debug)]
pub(crate) struct BudgetRequests {
    tap: AtomicU64,
    wake: AtomicU64,
    keys: AtomicU64,
    /// The share of the crossing that `tap` is about. A session's crossings
    /// come either from its stock publishers or from its ledger, never from
    /// both.
    measured_ppm: AtomicU64,
    /// Whether `keys` is about [`FilterError::Alloc`].
    keys_alloc: AtomicBool,
}

impl Default for BudgetRequests {
    fn default() -> Self {
        Self {
            tap: AtomicU64::new(0),
            wake: AtomicU64::new(0),
            keys: AtomicU64::new(0),
            measured_ppm: AtomicU64::new(NO_SHARE),
            keys_alloc: AtomicBool::new(false),
        }
    }
}

impl BudgetRequests {
    /// A stock publisher, for its own crossing; any number of them at once.
    /// Never blocks.
    ///
    /// The first share recorded stays. Whoever crosses afterwards requests
    /// the end for that one, which is a whole crossing of this session, so a
    /// publisher stopped before its own request holds up nobody.
    #[cold]
    pub(crate) fn post_stock_share(&self, generation: u64, observed_ppm: u64) {
        #[cfg(test)]
        pause::at(pause::Stage::BeforeFreeze);
        // Acquire when there is one: the request below is about it.
        let _ = self
            .measured_ppm
            .compare_exchange(NO_SHARE, observed_ppm, Release, Acquire);
        #[cfg(test)]
        pause::at(pause::Stage::AfterFreeze);
        self.tap.store(generation, SeqCst);
    }

    /// `mevStatus`, for the first crossing of the session's ledger, which is
    /// the only one it posts: any share is stored as it is.
    #[cold]
    pub(crate) fn post_service_share(&self, generation: u64, observed_ppm: u64) {
        self.measured_ppm.store(observed_ppm, Relaxed);
        self.tap.store(generation, SeqCst);
    }

    /// `mevStatus`. Never blocks.
    #[cold]
    pub(crate) fn post_wake_limits(&self, generation: u64) {
        self.wake.store(generation, SeqCst);
    }

    /// The session thread.
    #[cold]
    pub(crate) fn post_subscription_keys(&self, generation: u64, error: FilterError) {
        let alloc = match error {
            FilterError::Alloc => true,
            FilterError::ProbeLimit => false,
        };
        self.keys_alloc.store(alloc, Relaxed);
        self.keys.store(generation, SeqCst);
    }

    /// The cause to end the session of `generation` for, selected from the
    /// requests observed: the tap share, otherwise the wake limits,
    /// otherwise the keys. This is a priority, not the order of the posts.
    /// `None` for 0, which is no session. Nothing is written.
    ///
    /// The words are read one by one, the lowest priority first. A request
    /// that arrives after its word was read misses this decision.
    pub(crate) fn requested(&self, generation: u64) -> Option<BudgetCause> {
        if generation == 0 {
            return None;
        }
        let keys = self.keys.load(SeqCst) == generation;
        let wake = self.wake.load(SeqCst) == generation;
        let tap = self.tap.load(SeqCst) == generation;
        if tap {
            Some(BudgetCause::TapShare {
                observed_ppm: self.measured_ppm.load(Relaxed),
            })
        } else if wake {
            Some(BudgetCause::WakeLimits)
        } else if keys {
            let error = if self.keys_alloc.load(Relaxed) {
                FilterError::Alloc
            } else {
                FilterError::ProbeLimit
            };
            Some(BudgetCause::SubscriptionKeys(error))
        } else {
            None
        }
    }

    /// [`Self::requested`], after which there is no request: for tests that
    /// keep the session and post to it again, with no post under way.
    #[cfg(test)]
    pub(crate) fn take(&self, generation: u64) -> Option<BudgetCause> {
        let cause = self.requested(generation);
        for request in [&self.tap, &self.wake, &self.keys] {
            request.store(0, SeqCst);
        }
        self.measured_ppm.store(NO_SHARE, SeqCst);
        cause
    }
}

/// Stops a stock publisher in the middle of its post.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod pause {
    use std::{
        cell::RefCell,
        sync::mpsc::{Receiver, Sender, channel},
        time::Duration,
    };

    /// Where the publisher stops.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Stage {
        /// It has crossed; its share is not recorded.
        BeforeFreeze,
        /// Its share is recorded; the end is not requested.
        AfterFreeze,
    }

    type Hook = Box<dyn Fn(Stage)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// No stop and no wait for one is longer.
    const LONGEST: Duration = Duration::from_secs(10);

    pub(super) fn at(stage: Stage) {
        HOOK.with(|hook| {
            if let Some(hook) = hook.borrow().as_ref() {
                hook(stage);
            }
        });
    }

    /// The other side of a stop. Dropping it, by a failed assertion too,
    /// lets the publisher go on.
    pub(crate) struct Paused {
        reached: Receiver<()>,
        _resume: Sender<()>,
    }

    impl Paused {
        /// Waits until the publisher has stopped.
        pub(crate) fn wait(&self) {
            self.reached
                .recv_timeout(LONGEST)
                .expect("the publisher stops in its post");
        }
    }

    /// What the publishing thread calls first to be stopped at `stage` of
    /// its post, and the other side.
    pub(crate) fn stop_at(stage: Stage) -> (impl FnOnce() + Send, Paused) {
        let (stopped, reached) = channel();
        let (resume, resumed) = channel::<()>();
        let arm = move || {
            let hook: Hook = Box::new(move |at| {
                if at == stage {
                    let _ = stopped.send(());
                    let _ = resumed.recv_timeout(LONGEST);
                }
            });
            HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
        };
        let paused = Paused {
            reached,
            _resume: resume,
        };
        (arm, paused)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use {super::*, std::sync::Barrier};

    fn tap_share(observed_ppm: u64) -> Option<BudgetCause> {
        Some(BudgetCause::TapShare { observed_ppm })
    }

    /// A ledger's share is carried as it is, whatever its size, and a stock
    /// publisher's up to the largest there is.
    #[test]
    fn a_share_of_any_size_is_carried_whole() {
        for ppm in [0, 1, 20_000, 1 << 62, u64::MAX - 1, u64::MAX] {
            let requests = BudgetRequests::default();
            assert_eq!(requests.requested(1), None);
            requests.post_service_share(1, ppm);
            assert_eq!(requests.requested(1), tap_share(ppm));
        }
        let largest = crate::epoch::share_ppm(u64::MAX, 1_000_000_000);
        assert_eq!(largest, u64::MAX / 1_000);
        for ppm in [0, 1, 20_000, largest] {
            let requests = BudgetRequests::default();
            requests.post_stock_share(1, ppm);
            assert_eq!(requests.requested(1), tap_share(ppm));
            // Recorded: no later crossing changes it.
            requests.post_stock_share(1, 25_000);
            assert_eq!(requests.requested(1), tap_share(ppm));
        }
    }

    /// The selection goes by cause, not by the order of the posts.
    #[test]
    fn the_cause_is_selected_in_a_fixed_order() {
        let keys = FilterError::Alloc;
        let posts: [fn(&BudgetRequests); 3] = [
            |requests| requests.post_stock_share(1, 25_000),
            |requests| requests.post_wake_limits(1),
            |requests| requests.post_subscription_keys(1, FilterError::Alloc),
        ];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let requests = BudgetRequests::default();
            let mut posted = [false; 3];
            for post in order {
                posts[post](&requests);
                posted[post] = true;
                let expected = match posted {
                    [true, _, _] => tap_share(25_000),
                    [_, true, _] => Some(BudgetCause::WakeLimits),
                    _ => Some(BudgetCause::SubscriptionKeys(keys)),
                };
                assert_eq!(requests.requested(1), expected, "{order:?}: {posted:?}");
            }
        }
        let requests = BudgetRequests::default();
        requests.post_subscription_keys(1, FilterError::ProbeLimit);
        let expected = BudgetCause::SubscriptionKeys(FilterError::ProbeLimit);
        assert_eq!(requests.requested(1), Some(expected));
    }

    /// A request counts for the generation it names and for no other. The
    /// empty words are no request for generation 0.
    #[test]
    fn a_request_for_another_generation_is_none() {
        let requests = BudgetRequests::default();
        assert_eq!(requests.requested(0), None);
        requests.post_stock_share(2, 25_000);
        assert_eq!(requests.requested(0), None);
        requests.post_wake_limits(2);
        requests.post_subscription_keys(2, FilterError::Alloc);
        for other in [0, 1, 3] {
            assert_eq!(requests.requested(other), None);
        }
        assert_eq!(requests.requested(2), tap_share(25_000));
    }

    /// Stock publishers racing each other, a wake request and the reader:
    /// the first share read is one of theirs, whole, and every later read
    /// has that one.
    #[test]
    fn racing_posts_leave_one_whole_share() {
        const POSTERS: u64 = 4;
        for round in 0..200u64 {
            let requests = BudgetRequests::default();
            let start = Barrier::new(usize::try_from(POSTERS).unwrap() + 2);
            let share = |poster: u64| u64::MAX / 1_000 - round * POSTERS - poster;
            let mut read = Vec::new();
            std::thread::scope(|scope| {
                for poster in 0..POSTERS {
                    let (requests, start) = (&requests, &start);
                    scope.spawn(move || {
                        start.wait();
                        requests.post_stock_share(1, share(poster));
                    });
                }
                scope.spawn(|| {
                    start.wait();
                    requests.post_wake_limits(1);
                });
                start.wait();
                for _ in 0..50 {
                    read.extend(requests.requested(1));
                }
            });
            let last = requests.requested(1);
            assert!(
                (0..POSTERS).any(|poster| last == tap_share(share(poster))),
                "round {round}: {last:?}"
            );
            for cause in read {
                assert!(
                    cause == BudgetCause::WakeLimits || Some(cause) == last,
                    "round {round}: {cause:?}, then {last:?}"
                );
            }
        }
    }

    /// Every budget cause has the one wire code and counter index; the
    /// others keep theirs.
    #[test]
    fn every_end_has_its_wire_code_and_index() {
        let budget = [
            BudgetCause::TapShare { observed_ppm: 1 },
            BudgetCause::WakeLimits,
            BudgetCause::SubscriptionKeys(FilterError::ProbeLimit),
            BudgetCause::SubscriptionKeys(FilterError::Alloc),
        ];
        for cause in budget {
            let end = End::Budget(cause);
            assert_eq!((end.wire(), end.index()), (Some(DetachReason::Budget), 5));
            assert!(end.detail(1).to_string().starts_with(", cause "));
        }
        for (end, wire, index) in [
            (End::Disconnected, None, 0),
            (End::Replaced, Some(DetachReason::Replaced), 1),
            (End::Watchdog, Some(DetachReason::WatchdogTimeout), 2),
            (End::Protocol, Some(DetachReason::ProtocolFault), 3),
            (End::Administrative, Some(DetachReason::Administrative), 4),
            (End::Shutdown, Some(DetachReason::Shutdown), 6),
            (End::Goodbye, None, 7),
        ] {
            assert_eq!((end.wire(), end.index()), (wire, index), "{end:?}");
            assert_eq!(end.detail(1).to_string(), "", "{end:?}");
        }
    }
}
