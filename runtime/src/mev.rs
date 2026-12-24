//! Feed taps of the out-of-process MEV module in the bank (design 5.1, 5.2,
//! 5.5, 5.6, 18 and 19). The process-side host lives in `mev-host`; this
//! module only reads what the bank stores and publishes it.
//!
//! Without `--mev-socket` every hook costs one relaxed load and a branch
//! (`enabled`); the stock code then runs exactly as before.
//!
//! - `standalone_store`: non-transaction stores through
//!   `Bank::store_accounts_without_stakes_cache`. Matching runs before the
//!   store with the session and filter pinned; the stock store runs once,
//!   outside every MEV lock and timer; afterwards ring 2's lock is tried for
//!   at most 100 µs and, on success, one `ACCOUNT_WRITE` per matching account
//!   is published with `commit_seq = first + i` in store order. On
//!   contention every matching account is counted as dropped. A store with
//!   one matching account, the usual case (a sysvar update is one), has it
//!   shaped and sized before the lock is tried; that time is tap time. With
//!   several, the positions of up to 64 are noted before the store and only
//!   those accounts are read under the lock; a store with more is scanned
//!   under it and counted.
//! - `publish_commits`: one `TX_COMMIT` per matching transaction of a commit
//!   call, after the store and the status-cache update and before the commit
//!   returns (so inside the executing unit's exclusion window). The writes are
//!   exactly the store inputs selected by `collect_accounts_to_store`, visited
//!   through the same borrowed visitor; nothing is reloaded from the bank.
//!   On a host with service windows (section 4.5: `Host::new_validator`
//!   where 128-bit CAS is lock-free) the call takes the one-pass
//!   adjacent-owner route of `feed::tx_commit`, sampled and charged under
//!   the service's epochs; on a stock host the staged loop, charged to the
//!   per-thread budget. Both are held to the configured tap share.
//!
//! # Rebase note (source audit, design 19)
//!
//! Re-check all of the following on every rebase; each is an assumption of
//! the ordering argument, not something this module enforces.
//!
//! - `store_accounts_without_stakes_cache` is the only standalone store path
//!   (`store_account`, `store_accounts`, `store_account_without_stakes_cache`
//!   reach it); the transaction commit path stores through
//!   `rc.accounts.store_accounts` in `commit_transactions_with_transaction_refs`
//!   and is tapped there instead. A new direct `rc.accounts.store_accounts`
//!   caller is an untapped write.
//! - No production caller runs two standalone stores to one bank and key
//!   concurrently: bank preparation is synchronous before the bank is
//!   published, epoch work is joined before the following stores, reward
//!   partitions store each stake key once, freeze stores run under the bank
//!   hash write lock after the last commit, and the Alpenglow footer and
//!   genesis certificate stores run after in-flight commits drain or before
//!   record intake (critical-caller-audit, section19-ordering).
//! - The one standalone store that can overlap a transaction commit to the
//!   same bank is the TowerBFT recent-blockhashes boundary tick (PoH tick
//!   producer, `Bank::register_tick`). Its key is permanently reserved and
//!   demoted from writable for transactions, so no transaction writes it.
//!   It is excluded here before matching and before any lock, on every path;
//!   no other key is excluded.
//! - Banking and bundle stage commit while holding the batch's account locks
//!   and the bank's freeze read lock; unified-scheduler replay serialises
//!   conflicting tasks until the handler returns. A `TX_COMMIT` published
//!   before `commit_transactions_with_transaction_refs` returns therefore
//!   precedes any later conflicting store.
//! - Lifecycle: the host observes the replay-owned exit flag directly and is
//!   shut down and joined by the validator outside any bank lock; a hook
//!   thread reaches it only through the lock-free installation, and a
//!   publisher outliving an uninstall is dropped on its next use or at thread
//!   exit. A Geyser notifier re-entering a bank store on a hook thread finds
//!   the thread's publisher borrowed and stores without the tap.
//! - Bank-forks controller receiver (design 18.5): `BankForksController`
//!   creates exactly one command receiver (`bank_forks_controller.rs`
//!   87–98), owned by the single replay thread (`replay_stage.rs` spawn,
//!   reached from `validator.rs` through `tvu.rs`) until it exits. Each
//!   `InsertBank` moves a uniquely owned `Box<Bank>`; replay's handler is
//!   the only place it is accepted or definitively rejected, and both
//!   rejections publish `DISCARDED` there. A command that is never received
//!   (failed enqueue, or still queued when replay shuts down) is exempt: no
//!   event is guessed, because after a lost response replay may already
//!   have inserted the bank. Replay's Finalizer raises the shared exit flag
//!   the host observes, so no live replay or later leader window follows.
//!
//! # Bank lifecycle (`BANK_EVENT`, design 5.3, 18.5)
//!
//! One event per actual `BankId`: `CREATED` in `Bank::_new_from_parent`
//! after the id and ancestors exist and before block preparation (so before
//! any of the child's preparation stores); `FROZEN` when `Bank::freeze`
//! actually computes the hash; `ROOTED` for each bank above the previous
//! root on the path to a new root; `DEAD` where replay marks a slot dead
//! (soft or hard); `DISCARDED` for a never-rooted bank removed from bank
//! forks (pruning, `dump_slots` / `clear_bank`) or a replay candidate that
//! was definitively rejected before insertion. A bank that was rooted is
//! never reported discarded, even when it is pruned later. "Once" is per
//! event kind and `BankId`: a dead bank is later also discarded (cleared
//! for an `UpdateParent` restart, or pruned). The parent ids come from the
//! bank's own immutable `ancestors` (no parent lock). A bank without a
//! parent in them is a genesis or snapshot startup root, frozen and rooted
//! before any session can attach; it gets no event.
//!
//! Re-entry: lifecycle publication borrows the thread's publisher, so an
//! event raised while that thread is inside another publication would be
//! lost. The only publication that runs validator code inside the borrow
//! is the standalone store tap (the stock `store_accounts_unhooked`: the
//! accounts-db write, the stakes cache and, with Geyser, the synchronous
//! account-update notifier). None of these creates, freezes, roots, kills
//! or removes a bank, and no hook runs on `Bank::drop`, so no lifecycle
//! event is raised there.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use {
    solana_account::AccountSharedData,
    solana_accounts_db::storable_accounts::{AccountForStorage, StorableAccounts},
    solana_clock::Slot,
    solana_pubkey::Pubkey,
};

/// Where the transactions of one commit call sit in their block, for
/// `TX_COMMIT::tx_index`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransactionIndexes<'a> {
    /// Not known: every record carries `TX_INDEX_UNKNOWN`.
    #[default]
    Unknown,
    /// One index per transaction of the batch, by position (replay). A
    /// shorter list leaves the rest unknown.
    PerTransaction(&'a [usize]),
    /// The committed transactions are numbered from this index in batch
    /// order; a transaction that is not committed takes no number (banking,
    /// as the transaction status batch numbers them).
    CommittedFrom(usize),
}

impl TransactionIndexes<'_> {
    /// The block index of the transaction at `position`, of which
    /// `committed_before` committed transactions precede it in the batch.
    #[cfg_attr(
        not(all(
            target_os = "linux",
            target_env = "gnu",
            target_pointer_width = "64",
            target_endian = "little"
        )),
        allow(dead_code)
    )]
    fn index(&self, position: usize, committed_before: usize) -> Option<usize> {
        match self {
            Self::Unknown => None,
            Self::PerTransaction(indexes) => indexes.get(position).copied(),
            Self::CommittedFrom(start) => start.checked_add(committed_before),
        }
    }
}

/// Lends a store's accounts to the stock store while the tap keeps them:
/// forwards the whole [`StorableAccounts`] interface, the provided methods
/// included, to the borrowed value.
pub(crate) struct Borrowed<'r, S>(pub(crate) &'r S);

impl<'a, S: StorableAccounts<'a>> StorableAccounts<'a> for Borrowed<'_, S> {
    fn account<Ret>(
        &self,
        index: usize,
        callback: impl for<'local> FnMut(AccountForStorage<'local>) -> Ret,
    ) -> Ret {
        self.0.account(index, callback)
    }

    fn account_for_geyser<Ret>(
        &self,
        index: usize,
        callback: impl for<'local> FnMut(&'local Pubkey, &'local AccountSharedData) -> Ret,
    ) -> Ret {
        self.0.account_for_geyser(index, callback)
    }

    fn is_zero_lamport(&self, index: usize) -> bool {
        self.0.is_zero_lamport(index)
    }

    fn data_len(&self, index: usize) -> usize {
        self.0.data_len(index)
    }

    fn pubkey(&self, index: usize) -> &Pubkey {
        self.0.pubkey(index)
    }

    fn account_default_if_zero_lamport<Ret>(
        &self,
        index: usize,
        callback: impl for<'local> FnMut(AccountForStorage<'local>) -> Ret,
    ) -> Ret {
        self.0.account_default_if_zero_lamport(index, callback)
    }

    fn slot(&self, index: usize) -> Slot {
        self.0.slot(index)
    }

    fn slots_and_pubkeys(&self) -> impl Iterator<Item = (Slot, &Pubkey)> {
        self.0.slots_and_pubkeys()
    }

    fn target_slot(&self) -> Slot {
        self.0.target_slot()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

pub mod query;

/// Bank lifecycle events (see the module documentation).
pub mod lifecycle {
    use {crate::bank::Bank, solana_accounts_db::bank_id::BankId, solana_clock::Slot};

    /// Which lifecycle event.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Event {
        Created,
        Frozen,
        Rooted,
        Dead,
        Discarded,
    }

    /// The ids an event names, copied out of a bank.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct BankIds {
        pub slot: Slot,
        pub bank_id: u64,
        pub parent_slot: Slot,
        pub parent_bank_id: u64,
    }

    impl BankIds {
        /// The bank's ids and its actual parent's, from its immutable
        /// ancestors (built from real `(slot, BankId)` pairs before
        /// preparation, kept through squash). Takes no lock. `None` for a
        /// bank without a parent in them (a startup root).
        pub fn of(bank: &Bank) -> Option<Self> {
            let slot = bank.slot();
            let parent_slot = bank.parent_slot();
            if parent_slot == slot {
                return None;
            }
            let (_, parent_bank_id) = bank
                .ancestors
                .iter_slots()
                .rev()
                .zip(bank.ancestors.iter_bank_ids().rev())
                .find(|(ancestor, _)| *ancestor == parent_slot)?;
            Some(Self {
                slot,
                bank_id: u64::from(bank.bank_id()),
                parent_slot,
                parent_bank_id: u64::from(parent_bank_id),
            })
        }

        /// A child's ids with its parent in hand.
        pub(crate) fn with_parent(bank: &Bank, parent: &Bank) -> Self {
            Self {
                slot: bank.slot(),
                bank_id: u64::from(bank.bank_id()),
                parent_slot: parent.slot(),
                parent_bank_id: u64::from(parent.bank_id()),
            }
        }
    }

    /// Publishes `event` on ring 3 if a session is attached: the ring lock
    /// is tried for at most 100 µs, a miss is counted once as a contention
    /// loss. Returns whether the record was published.
    #[inline]
    pub fn publish(event: Event, ids: &BankIds) -> bool {
        super::enabled() && super::publish_event(event, ids)
    }

    /// `publish` for `bank`; the ids are only read when a session is
    /// attached.
    #[inline]
    pub fn publish_bank(event: Event, bank: &Bank) -> bool {
        super::enabled() && BankIds::of(bank).is_some_and(|ids| super::publish_event(event, &ids))
    }

    /// Whether the bank `(slot, bank_id)` is `chain` itself or one of its
    /// ancestors, by its actual id: another bank at the same slot is not.
    /// Reads only `chain`'s immutable ancestors, so it does not depend on
    /// bank forks' state or on what was removed or squashed before.
    pub(crate) fn on_chain_of(chain: &Bank, slot: Slot, bank_id: BankId) -> bool {
        let ancestors = &chain.ancestors;
        ancestors.contains_key(&slot)
            && ancestors
                .iter_slots()
                .rev()
                .zip(ancestors.iter_bank_ids().rev())
                .any(|pair| pair == (slot, bank_id))
    }
}

/// The entry of a unified-scheduler handler thread (design 21.5), before
/// its task loop: when `--mev-socket` is configured, creates the thread's
/// publisher off the commit path, warming its per-thread session access, so
/// the first replayed commit it publishes does no first-use work. The origin
/// is not written: a fresh handler thread already has replay's origin 0.
/// Unconfigured: one relaxed load and a branch; no thread-local is touched.
/// Called nowhere else: rarely publishing threads (Rayon standalone stores,
/// bank creation) are not warmed.
#[inline]
pub fn scheduler_handler_start() {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64",
        target_endian = "little"
    ))]
    if mev_host::configured() {
        let _ = mev_host::with_publisher(|_| ());
    }
}

/// The one key excluded from standalone publication (see the rebase note).
fn is_excluded(pubkey: &Pubkey) -> bool {
    *pubkey == solana_sdk_ids::sysvar::recent_blockhashes::ID
}

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub use feed::enabled;
#[cfg(all(
    any(test, feature = "mev-tx-bench"),
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub use feed::tx_bench;
#[cfg(all(
    test,
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub(crate) use feed::{error_fields, test_counters};
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub(crate) use feed::{publish_commits, publish_event, standalone_store};
#[cfg(not(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
)))]
pub use unsupported::enabled;
#[cfg(not(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
)))]
pub(crate) use unsupported::{publish_commits, publish_event, standalone_store};

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
))]
mod feed {
    use {
        super::{TransactionIndexes, is_excluded},
        crate::{account_saver::visit_stored_accounts, bank::BankId},
        agave_feature_set::FeatureSet,
        mev_api::wire::{
            ACCT_CLOSED, ACCT_DATA_OMITTED, ACCT_DATA_TRUNCATED, ACCT_EXECUTABLE, AccountWrite,
            ERR_IX_NONE, FeedPrefix, KIND_ACCOUNT_WRITE, KIND_TX_COMMIT, TX_INDEX_UNKNOWN,
            TX_ORIGIN_MASK, TxBody, TxBodyEncoder, TxCommit, TxCommitEncoder, TxVersion, WireError,
            encode_account_write_direct, record_len,
        },
        mev_host::{Filter, Publish, StandaloneBatch},
        solana_account::ReadableAccount,
        solana_accounts_db::storable_accounts::StorableAccounts,
        solana_clock::Slot,
        solana_instruction_error::InstructionError,
        solana_pubkey::Pubkey,
        solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
        solana_svm::transaction_processing_result::{
            ProcessedTransaction, TransactionProcessingResult,
            TransactionProcessingResultExtensions,
        },
        solana_svm_transaction::svm_message::SVMMessage,
        solana_transaction::versioned::TransactionVersion,
        solana_transaction_error::TransactionError,
    };

    /// The hook gate: one relaxed load and a branch.
    #[inline(always)]
    pub fn enabled() -> bool {
        mev_host::enabled()
    }

    /// The windowed `TX_COMMIT` route (design 26.4, 26.5, section 4.5): what
    /// [`publish_commits`] takes on a publisher with service windows.
    mod tx_commit;

    /// Bench and test access to the `TX_COMMIT` tap, its archived controls
    /// and verification aids; not in a normal build.
    #[cfg(any(test, feature = "mev-tx-bench"))]
    pub mod tx_bench;

    /// Publishes one `BANK_EVENT` (see [`super::lifecycle`]).
    pub(crate) fn publish_event(
        event: super::lifecycle::Event,
        ids: &super::lifecycle::BankIds,
    ) -> bool {
        use {super::lifecycle::Event, mev_api::wire::BankEventKind};
        let kind = match event {
            Event::Created => BankEventKind::Created,
            Event::Frozen => BankEventKind::Frozen,
            Event::Rooted => BankEventKind::Rooted,
            Event::Dead => BankEventKind::Dead,
            Event::Discarded => BankEventKind::Discarded,
        };
        mev_host::with_publisher(|publisher| {
            publisher.bank_event(
                kind,
                ids.slot,
                ids.bank_id,
                ids.parent_slot,
                ids.parent_bank_id,
            )
        })
        .is_some_and(|outcome| matches!(outcome, mev_host::EventOutcome::Published { .. }))
    }

    /// Test-only witnesses of what the standalone tap attempted on this
    /// thread.
    #[cfg(test)]
    pub(crate) mod test_counters {
        use std::cell::Cell;

        thread_local! {
            static STANDALONE_PINNED: Cell<u64> = const { Cell::new(0) };
            static STANDALONE_LOCK_ATTEMPTS: Cell<u64> = const { Cell::new(0) };
            static SIZED_BEFORE_LOCK: Cell<(u64, usize)> = const { Cell::new((0, 0)) };
        }

        /// A sole match was shaped and sized, before ring 2's lock is tried.
        pub(super) fn note_sized_before_lock(len: usize) {
            SIZED_BEFORE_LOCK.with(|cell| cell.set((cell.get().0.wrapping_add(1), len)));
        }

        /// Sole matches on this thread that were sized before the lock was
        /// tried, and the body length of the last of them.
        pub(crate) fn sized_before_lock() -> (u64, usize) {
            SIZED_BEFORE_LOCK.with(Cell::get)
        }

        pub(super) fn note_pinned() {
            STANDALONE_PINNED.with(|cell| cell.set(cell.get().wrapping_add(1)));
        }

        pub(super) fn note_lock_attempt() {
            STANDALONE_LOCK_ATTEMPTS.with(|cell| cell.set(cell.get().wrapping_add(1)));
        }

        /// Standalone stores on this thread that pinned a session.
        pub(crate) fn standalone_pinned() -> u64 {
            STANDALONE_PINNED.with(Cell::get)
        }

        /// Standalone stores on this thread that tried ring 2's lock.
        pub(crate) fn standalone_lock_attempts() -> u64 {
            STANDALONE_LOCK_ATTEMPTS.with(Cell::get)
        }
    }

    /// Bytes an account copy of `len` occupies in a record (padded to 8).
    fn padded(len: usize) -> Option<usize> {
        len.checked_next_multiple_of(8)
    }

    /// One stored account as it goes on the wire.
    struct Shaped<'d> {
        fixed: AccountWrite,
        data: &'d [u8],
        /// Bytes the copy occupies (`data` padded to 8).
        cost: usize,
        /// The record carries `DATA_TRUNCATED` for this account.
        truncated: bool,
    }

    impl Shaped<'_> {
        /// Body bytes of the `ACCOUNT_WRITE` this account becomes: the
        /// prefix, the fixed part and the padded copy.
        fn body_len(&self) -> Option<usize> {
            FeedPrefix::SIZE
                .checked_add(AccountWrite::SIZE)?
                .checked_add(self.cost)
        }
    }

    /// Padded data bytes a record of at most `max_body` body bytes has for
    /// an account copy: what the prefix and the fixed part leave. The same
    /// for every account of a store.
    fn copy_budget(max_body: usize) -> usize {
        max_body
            .saturating_sub(FeedPrefix::SIZE)
            .saturating_sub(AccountWrite::SIZE)
    }

    /// The subscription's limit on the data bytes copied per account.
    fn account_limit(filter: &Filter) -> usize {
        usize::try_from(filter.max_account_bytes()).unwrap_or(usize::MAX)
    }

    /// [`shape_selected`] with the selection and the copy limit looked up in
    /// `filter`.
    fn shape<'d>(
        filter: &Filter,
        pubkey: &Pubkey,
        account: &'d impl ReadableAccount,
        budget: usize,
    ) -> Shaped<'d> {
        let selected = filter.wants_data(pubkey.as_array(), account.owner().as_array());
        shape_selected(selected, account_limit(filter), pubkey, account, budget)
    }

    /// Shapes one stored account with at most `budget` padded data bytes
    /// (design 4.5, 5.1, 5.5). `selected` says whether the subscription
    /// wants its data, and `limit` is the subscription's per-account copy
    /// limit. No filter is consulted.
    /// - closed (`lamports == 0`): `CLOSED`, nothing copied whatever the
    ///   subscription, the real `data_len`, and for a non-empty source
    ///   `DATA_TRUNCATED` if selected or `DATA_OMITTED` if not;
    /// - not selected: `DATA_OMITTED`, nothing copied;
    /// - selected: up to `limit` and the budget, `DATA_TRUNCATED` when
    ///   short.
    fn shape_selected<'d>(
        selected: bool,
        limit: usize,
        pubkey: &Pubkey,
        account: &'d impl ReadableAccount,
        budget: usize,
    ) -> Shaped<'d> {
        let data = account.data();
        let lamports = account.lamports();
        let mut flags = if account.executable() {
            ACCT_EXECUTABLE
        } else {
            0
        };
        let mut copied: &[u8] = &[];
        let mut truncated = false;
        if lamports == 0 {
            flags |= ACCT_CLOSED;
            if !selected {
                flags |= ACCT_DATA_OMITTED;
            } else if !data.is_empty() {
                flags |= ACCT_DATA_TRUNCATED;
                truncated = true;
            }
        } else if !selected {
            flags |= ACCT_DATA_OMITTED;
        } else {
            let want = data.len().min(limit);
            let len = if padded(want).is_some_and(|cost| cost <= budget) {
                want
            } else {
                // Short of the whole wanted copy: as much as fits, whole
                // 8-byte units, which is less than `want`.
                budget
                    .checked_div(8)
                    .and_then(|units| units.checked_mul(8))
                    .unwrap_or(0)
                    .min(want)
            };
            copied = data.get(..len).unwrap_or(&[]);
            if copied.len() < data.len() {
                flags |= ACCT_DATA_TRUNCATED;
                truncated = true;
            }
        }
        Shaped {
            fixed: AccountWrite {
                pubkey: *pubkey.as_array(),
                owner: *account.owner().as_array(),
                lamports,
                data_len: u32::try_from(data.len()).unwrap_or(u32::MAX),
                acct_flags: flags,
                ..AccountWrite::ZERO
            },
            data: copied,
            cost: padded(copied.len()).unwrap_or(usize::MAX),
            truncated,
        }
    }

    // ----- Standalone stores (design 5.2, 19) -----

    /// Runs the standalone tap around `store`, which performs the stock
    /// store of `accounts`. `store` is taken and run here exactly when a
    /// session was pinned for it; otherwise it is left in place and the
    /// caller must run it (it always does, unconditionally, afterwards).
    pub(crate) fn standalone_store<'a, S, F>(
        slot: Slot,
        bank_id: BankId,
        accounts: &S,
        store: &mut Option<F>,
    ) where
        S: StorableAccounts<'a>,
        F: FnOnce(),
    {
        // The excluded key never reaches matching, the publisher or a lock.
        if (0..accounts.len()).all(|index| is_excluded(accounts.pubkey(index))) {
            return;
        }
        let _ = mev_host::with_publisher(|publisher| {
            let Some(mut standalone) = publisher.standalone() else {
                return;
            };
            #[cfg(test)]
            test_counters::note_pinned();
            let plan = plan_matches(standalone.filter(), accounts);
            standalone.end_matching();
            // The stock store: outside every MEV lock, not timed as tap work.
            if let Some(store) = store.take() {
                store();
            }
            if plan.matching == 0 {
                return;
            }
            #[cfg(test)]
            test_counters::note_lock_attempt();
            // Tap time again from here: what is prepared below, the tries
            // for ring 2's lock and the publication, charged once.
            let post = standalone.after_store();
            let budget = copy_budget(post.max_body());
            let limit = account_limit(post.filter());
            if plan.matching == 1 {
                publish_sole(post, slot, bank_id, accounts, &plan, limit, budget);
            } else if plan.is_complete() {
                let _ = post.publish(plan.matching, |batch| {
                    publish_planned(batch, slot, bank_id, accounts, &plan, limit, budget);
                });
            } else {
                // Counted here, before the lock: once per such store,
                // whether it then publishes, misses or is stale.
                post.note_match_index_overflow();
                let _ = post.publish(plan.matching, |batch| {
                    publish_matching(batch, slot, bank_id, accounts, budget);
                });
            }
        });
    }

    /// Matching accounts of one store whose positions are kept for its
    /// publication (design 25.5). A store with more is published by a scan
    /// under ring 2's lock.
    const MATCH_PLAN_CAPACITY: usize = 64;

    /// What the pass before the store found: how many accounts match, and
    /// for the first [`MATCH_PLAN_CAPACITY`] of them, in store order, where
    /// each one is and whether its data is wanted. Of fixed size, on the
    /// stack.
    #[derive(Clone, Copy)]
    struct MatchPlan {
        /// Store positions of the kept matches.
        positions: [usize; MATCH_PLAN_CAPACITY],
        /// Bit `n`: the data of the match at `positions[n]` is wanted.
        wants_data: u64,
        /// Matching accounts of the whole store, kept or not.
        matching: u64,
    }

    // One selection bit per position, and nothing owned outside the value
    // (`Copy`, and no larger than its two arrays' worth and the count).
    const _: () = {
        const fn owns_nothing<T: Copy>() {}
        owns_nothing::<MatchPlan>();
        assert!(MATCH_PLAN_CAPACITY == u64::BITS as usize);
        assert!(size_of::<MatchPlan>() <= (MATCH_PLAN_CAPACITY + 2) * size_of::<u64>());
    };

    impl MatchPlan {
        const EMPTY: Self = Self {
            positions: [0; MATCH_PLAN_CAPACITY],
            wants_data: 0,
            matching: 0,
        };

        /// The bit of the `nth` kept match; none beyond the capacity.
        fn bit(nth: usize) -> u64 {
            u32::try_from(nth)
                .ok()
                .and_then(|nth| 1u64.checked_shl(nth))
                .unwrap_or(0)
        }

        /// Counts the next match, at `position`, and keeps it if there is
        /// room. `wants_data` is asked only for a match that is kept.
        fn push(&mut self, position: usize, wants_data: impl FnOnce() -> bool) {
            let nth = usize::try_from(self.matching).unwrap_or(usize::MAX);
            if let Some(kept) = self.positions.get_mut(nth) {
                *kept = position;
                if wants_data() {
                    self.wants_data |= Self::bit(nth);
                }
            }
            self.matching = self.matching.saturating_add(1);
        }

        /// Whether every match of the store was kept.
        fn is_complete(&self) -> bool {
            usize::try_from(self.matching).is_ok_and(|matching| matching <= MATCH_PLAN_CAPACITY)
        }

        /// The kept matches in store order: position, and whether the data
        /// is wanted.
        fn kept(&self) -> impl Iterator<Item = (usize, bool)> + '_ {
            let len = usize::try_from(self.matching).unwrap_or(usize::MAX);
            self.positions
                .iter()
                .take(len)
                .enumerate()
                .map(|(nth, &position)| (position, self.wants_data & Self::bit(nth) != 0))
        }
    }

    /// Matches the accounts of the store against the filter: the one pass
    /// over all of them, before the store and outside every lock.
    fn plan_matches<'a>(filter: &Filter, accounts: &impl StorableAccounts<'a>) -> MatchPlan {
        let mut plan = MatchPlan::EMPTY;
        if !filter.is_subscribed() || filter.is_empty() {
            return plan;
        }
        for index in 0..accounts.len() {
            let pubkey = accounts.pubkey(index);
            if is_excluded(pubkey) {
                continue;
            }
            accounts.account(index, |account| {
                let (key, owner) = (pubkey.as_array(), account.owner().as_array());
                if filter.matches_account(key, owner) {
                    plan.push(index, || filter.wants_data(key, owner));
                }
            });
        }
        plan
    }

    /// Checks, in builds with debug assertions only, that an account of the
    /// plan is what it was counted as. The filter is the pinned one and the
    /// store's input is immutable, so it is. Looks at the account the caller
    /// has borrowed and reads nothing of the store.
    fn debug_assert_planned(
        filter: &Filter,
        pubkey: &Pubkey,
        account: &impl ReadableAccount,
        wants_data: bool,
    ) {
        debug_assert!(
            !is_excluded(pubkey)
                && filter.matches_account(pubkey.as_array(), account.owner().as_array())
        );
        debug_assert_eq!(
            filter.wants_data(pubkey.as_array(), account.owner().as_array()),
            wants_data
        );
    }

    /// One shaped account as an `ACCOUNT_WRITE` on ring 2, straight into the
    /// reservation and bounded by `len`, its body length
    /// ([`Shaped::body_len`]), which the caller has computed: a record the
    /// encoder refuses, or one that does not fit, is dropped unpublished.
    /// The only encoder of the standalone tap, for one match and for
    /// several. Under the lock it offers `len`, encodes with the one copy
    /// of the data, and commits what was appended.
    fn publish_shaped(
        batch: &mut StandaloneBatch<'_>,
        slot: Slot,
        bank_id: BankId,
        commit_seq: u64,
        shaped: &Shaped<'_>,
        len: usize,
    ) {
        let outcome = batch.publish(KIND_ACCOUNT_WRITE, len, |record, publish_ns| {
            let prefix = FeedPrefix {
                publish_ns,
                slot,
                bank_id: u64::from(bank_id),
                commit_seq,
            };
            encode_account_write_direct(record, &prefix, &shaped.fixed, shaped.data).map(|_| ())
        });
        // Counted nowhere, and the number is taken (`Tap::reserve_seq`).
        debug_assert_ne!(outcome, Publish::TooLarge, "commit_seq {commit_seq}");
        if shaped.truncated && matches!(outcome, Publish::Published { .. }) {
            batch.note_truncated();
        }
    }

    /// A store with exactly one matching account, the one `plan` kept (it
    /// may have other accounts that do not match). The account is read once
    /// and shaped here, outside ring 2's lock: the flags, the copy length
    /// and the record's size are all decided before the lock is tried. Under
    /// the lock remain the `commit_seq` reservation, the offer, the encoding
    /// with the one copy of the borrowed data into the ring, and the commit.
    ///
    /// Should the record's size not be representable, nothing is published,
    /// the lock is not tried, and the time is still charged (when the handle
    /// is dropped).
    fn publish_sole<'a>(
        post: mev_host::PostStore<'_>,
        slot: Slot,
        bank_id: BankId,
        accounts: &impl StorableAccounts<'a>,
        plan: &MatchPlan,
        limit: usize,
        budget: usize,
    ) {
        let Some((index, wants_data)) = plan.kept().next() else {
            return;
        };
        let pubkey = accounts.pubkey(index);
        // The handle is consumed by the one call of the callback.
        let mut post = Some(post);
        accounts.account(index, |account| {
            let Some(post) = post.take() else {
                return;
            };
            debug_assert_planned(post.filter(), pubkey, &account, wants_data);
            let shaped = shape_selected(wants_data, limit, pubkey, &account, budget);
            let Some(len) = shaped.body_len() else {
                return;
            };
            #[cfg(test)]
            test_counters::note_sized_before_lock(len);
            let _ = post.publish(1, |batch| {
                let commit_seq = batch.first_seq();
                publish_shaped(batch, slot, bank_id, commit_seq, &shaped, len);
            });
        });
    }

    /// Publishes the matches of a complete `plan` in store order under ring
    /// 2's lock, match `i` with `commit_seq = first_seq + i`. A record that
    /// does not fit the ring is a ring loss; its sequence is not reused.
    ///
    /// Only the planned positions are read, and no filter is consulted
    /// (design 25.5), so the hold grows with what is published and not with
    /// the size of the store. Each account is shaped under the lock: a
    /// `StorableAccounts` source lends it only for the duration of its
    /// callback, so shaping beforehand would need a buffer per account. That
    /// is bounded integer work and reads no clock; `limit` and `budget` are
    /// the store's and are computed before the lock.
    fn publish_planned<'a>(
        batch: &mut StandaloneBatch<'_>,
        slot: Slot,
        bank_id: BankId,
        accounts: &impl StorableAccounts<'a>,
        plan: &MatchPlan,
        limit: usize,
        budget: usize,
    ) {
        let first_seq = batch.first_seq();
        for (offset, (index, wants_data)) in (0u64..).zip(plan.kept()) {
            let pubkey = accounts.pubkey(index);
            let commit_seq = first_seq.saturating_add(offset);
            accounts.account(index, |account| {
                debug_assert_planned(batch.filter(), pubkey, &account, wants_data);
                let shaped = shape_selected(wants_data, limit, pubkey, &account, budget);
                if let Some(len) = shaped.body_len() {
                    publish_shaped(batch, slot, bank_id, commit_seq, &shaped, len);
                }
            });
        }
    }

    /// Publishes a store with more matches than a [`MatchPlan`] keeps, in
    /// store order under ring 2's lock, account `i` of the matches with
    /// `commit_seq = first_seq + i`.
    ///
    /// The accounts are read, matched and shaped under the lock, one at a
    /// time, so the hold grows with the length of the store. This is the one
    /// accepted exception of design 25.5, counted in
    /// `ring2_match_index_overflow_stores`: releasing the lock between
    /// records would let another store's records in between this one's.
    fn publish_matching<'a>(
        batch: &mut StandaloneBatch<'_>,
        slot: Slot,
        bank_id: BankId,
        accounts: &impl StorableAccounts<'a>,
        budget: usize,
    ) {
        let filter = batch.filter();
        let first_seq = batch.first_seq();
        let reserved = batch.reserved();
        let mut offset = 0u64;
        for index in 0..accounts.len() {
            if offset >= reserved {
                break;
            }
            let pubkey = accounts.pubkey(index);
            if is_excluded(pubkey) {
                continue;
            }
            let commit_seq = first_seq.saturating_add(offset);
            let matched = accounts.account(index, |account| {
                if !filter.matches_account(pubkey.as_array(), account.owner().as_array()) {
                    return false;
                }
                let shaped = shape(filter, pubkey, &account, budget);
                // Counted as a match either way; its sequence is not reused.
                if let Some(len) = shaped.body_len() {
                    publish_shaped(batch, slot, bank_id, commit_seq, &shaped, len);
                }
                true
            });
            if matched {
                offset = offset.saturating_add(1);
            }
        }
    }

    // ----- Transaction commits (design 5.1, 5.5, 5.6, 18) -----

    /// Publishes one `TX_COMMIT` per matching transaction of a commit call.
    /// Call it after the call's store, before the commit returns.
    ///
    /// The route is the thread's publisher's (section 4.5): on a publisher
    /// that charges service windows (a host built by
    /// `Host::new_validator` where 128-bit CAS is lock-free), the windowed
    /// one-pass route of [`tx_commit`]; otherwise (the stock fallback, or a
    /// host built by `Host::new`) the staged loop of [`publish_staged`] on
    /// an ordinary `Tap`, charged to the stock per-thread budget.
    pub(crate) fn publish_commits<Tx: TransactionWithMeta>(
        slot: Slot,
        bank_id: BankId,
        feature_set: &FeatureSet,
        txs: &[Tx],
        results: &[TransactionProcessingResult],
        indexes: TransactionIndexes<'_>,
    ) {
        let _ = mev_host::with_publisher(|publisher| {
            if publisher.has_service_windows() {
                tx_commit::publish_windowed(
                    publisher,
                    slot,
                    bank_id,
                    feature_set,
                    txs,
                    results,
                    indexes,
                );
            } else {
                publish_staged(publisher, slot, bank_id, feature_set, txs, results, indexes);
            }
        });
    }

    /// The staged `TX_COMMIT` loop on `publisher`'s ordinary `Tap`: the
    /// route of a stock host, unchanged.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn publish_staged<Tx: TransactionWithMeta>(
        publisher: &mut mev_host::Publisher,
        slot: Slot,
        bank_id: BankId,
        feature_set: &FeatureSet,
        txs: &[Tx],
        results: &[TransactionProcessingResult],
        indexes: TransactionIndexes<'_>,
    ) {
        {
            let Some(mut tap) = publisher.tap() else {
                return;
            };
            {
                let filter = tap.filter();
                if !filter.is_subscribed() || filter.is_empty() {
                    return;
                }
            }
            // Simple votes first, then the subscription (design 5.1).
            let mut matching = 0u64;
            for (tx, result) in txs.iter().zip(results) {
                let Some(processed) = result.processed_transaction() else {
                    continue;
                };
                if tx.is_simple_vote_transaction() {
                    continue;
                }
                if selects(tap.filter(), tx, processed) {
                    matching = matching.saturating_add(1);
                } else {
                    tap.note_filtered();
                }
            }
            if matching == 0 {
                return;
            }
            // One block per call, in execution order (design 5.6). Every
            // matching transaction is offered a record (design 21.3), so
            // the block is used in full; a number is lost only with its
            // record (a full ring or no pool ring).
            let first_seq = tap.reserve_seq(matching);
            // Admission (design 21.3) keeps this at 144 or more: the whole
            // fixed part fits every pool ring.
            let ring_record = tap.max_body().saturating_add(RECORD_HEADER);
            let mut call_left =
                usize::try_from(tap.limits().max_commit_call_bytes).unwrap_or(usize::MAX);
            let origin = mev_host::origin() & TX_ORIGIN_MASK;
            let mut reserve = Reserve::of(call_left, matching, || {
                staged_lists(tap.filter(), txs, results, matching)
            });
            let mut offset = 0u64;
            let mut committed_before = 0usize;
            for (position, (tx, result)) in txs.iter().zip(results).enumerate() {
                let Some(processed) = result.processed_transaction() else {
                    continue;
                };
                let committed = committed_before;
                committed_before = committed_before.saturating_add(1);
                if offset >= matching {
                    break;
                }
                if tx.is_simple_vote_transaction() || !selects(tap.filter(), tx, processed) {
                    continue;
                }
                let commit_seq = first_seq.saturating_add(offset);
                offset = offset.saturating_add(1);
                let later = matching.saturating_sub(offset);
                // Forced floor only when the call's cap is exhausted; a
                // ring limit of 160 (an admitted --mev-max-record-bytes)
                // still plans normally, so a transaction that stored
                // nothing is not marked WRITES_TRUNCATED for it.
                let call_cap = reserve.cap(call_left, later, || list_record(tx, processed));
                let mut plan = match reserve.body(call_cap, ring_record) {
                    Some(max_body) => Plan::new(tap.filter(), tx, processed, max_body),
                    None => Plan::floor(),
                };
                // Cut under the constant bound: the later lists exactly.
                if reserve.is_loose(call_cap, ring_record) && plan.truncated {
                    let rest = txs.get(position.saturating_add(1)..).unwrap_or_default();
                    let rest_results = results
                        .get(position.saturating_add(1)..)
                        .unwrap_or_default();
                    let lists = staged_lists(tap.filter(), rest, rest_results, later);
                    let list = list_record(tx, processed);
                    let call_cap = reserve.tighten(call_left, later, list, lists);
                    plan = match reserve.body(call_cap, ring_record) {
                        Some(max_body) => Plan::new(tap.filter(), tx, processed, max_body),
                        None => Plan::floor(),
                    };
                }
                let (err_code, err_ix, err_custom) = error_fields(status(processed));
                let fixed = TxCommit {
                    signature: *tx.signature().as_array(),
                    fee: processed.fee_details().total_fee(),
                    compute_units: processed.executed_units(),
                    compute_unit_price: tx
                        .transaction_configuration(feature_set)
                        .map(|config| config.compute_unit_price_in_microlamports())
                        .unwrap_or(0),
                    tx_index: indexes
                        .index(position, committed)
                        .and_then(|index| u32::try_from(index).ok())
                        .unwrap_or(TX_INDEX_UNKNOWN),
                    err_code,
                    err_ix,
                    tx_flags: origin,
                    err_custom,
                    ..TxCommit::ZERO
                };
                // The encoded length, carried out of `fill`: only a committed
                // record is charged, at its 16-rounded length (a ring `PAD`
                // is not part of it).
                let mut encoded = 0usize;
                let outcome =
                    tap.publish_with_filter(KIND_TX_COMMIT, plan.total, |filter, out, now_ns| {
                        let fixed = TxCommit {
                            prefix: FeedPrefix {
                                publish_ns: now_ns,
                                slot,
                                bank_id: u64::from(bank_id),
                                commit_seq,
                            },
                            ..fixed
                        };
                        let len = plan.encode(filter, tx, processed, &fixed, out)?;
                        encoded = len;
                        Some(len)
                    });
                // Counted nowhere, and the number is taken (`Tap::reserve_seq`).
                debug_assert_ne!(outcome, Publish::TooLarge, "commit_seq {commit_seq}");
                // Full, no ring, stale or cancelled: nothing was written and
                // nothing is charged; a loss is counted where it is real.
                if !matches!(outcome, Publish::Published { .. }) {
                    continue;
                }
                let charged = record_len(encoded)
                    .and_then(|len| usize::try_from(len).ok())
                    .unwrap_or(usize::MAX);
                call_left = call_left.saturating_sub(charged);
                tap.note_call_bytes(u64::try_from(charged).unwrap_or(u64::MAX));
                if plan.truncated {
                    tap.note_truncated();
                }
                if plan.floor {
                    tap.note_floor_summary();
                }
            }
        }
    }

    /// The 16-byte ring record header; records are multiples of 16.
    const RECORD_HEADER: usize = 16;
    const RECORD_ALIGN_MASK: usize = !(RECORD_HEADER - 1);
    /// The floor record (design 21.3): the fixed part and the header, 160
    /// bytes, already a multiple of 16.
    const FLOOR_RECORD: usize = TxCommit::SIZE + RECORD_HEADER;

    /// The largest record (header included) the call's cap leaves the next
    /// matching transaction when one floor record is kept for each of the
    /// `later` matches still to come ([`Reserve::Floors`]): what is left of
    /// `max_commit_call_bytes` after them, rounded down to 16. The record is
    /// also bounded by the ring's maximum. At or below [`FLOOR_RECORD`] the
    /// transaction gets the floor record, which the cap does not limit: so
    /// a call publishes at most `max(cap, 160 × matches)` bytes. Saturating;
    /// no allocation.
    fn call_record_cap(call_left: usize, later: u64) -> usize {
        call_left.saturating_sub(reserved(later, FLOOR_RECORD)) & RECORD_ALIGN_MASK
    }

    /// `each` bytes for every one of `later` matches; saturating.
    #[inline(always)]
    fn reserved(later: u64, each: usize) -> usize {
        usize::try_from(later)
            .unwrap_or(usize::MAX)
            .saturating_mul(each)
    }

    /// No list record of a transaction the runtime accepts is longer (see
    /// [`list_record`]). The bound is not the sum of the largest entry
    /// count and the largest body: a transaction's account keys, which
    /// become the entries (88 bytes each, at most 96, a V1 message's
    /// account lock limit), and its instructions, which become the body,
    /// share the transaction's size limit, so many entries leave a short
    /// body and a long body few entries. That keeps a V1 transaction's
    /// list record at about 14,700 bytes at most and a legacy or v0
    /// transaction's at about 12,200. 64 times the bound, a full banking
    /// batch, is the default `max_commit_call_bytes`. A longer list record
    /// (only under a raised `transaction_account_lock_limit`) can be cut
    /// by the call's cap as it was before the lists were kept
    /// ([`Reserve::tighten`]); the call's bytes stay bounded.
    const LIST_BOUND: usize = 16 << 10;

    /// The list record of a matching transaction: its whole record without
    /// account data (header, fixed part, every write entry, the body if the
    /// message can be represented), as the ring charges it. What a call
    /// keeps back for a later match, so that the call's cap takes only data
    /// from it. One walk over the stored accounts and [`body_layout`].
    fn list_record<Tx: SVMMessage>(tx: &Tx, processed: &ProcessedTransaction) -> usize {
        let mut entries = 0usize;
        visit_stored_accounts(tx, processed, |_, _| {
            entries = entries.saturating_add(1);
        });
        let body = TxCommit::SIZE
            .saturating_add(entries.saturating_mul(AccountWrite::SIZE))
            .saturating_add(body_layout(tx).map_or(0, |(_, len)| len));
        record_len(body)
            .and_then(|len| usize::try_from(len).ok())
            .unwrap_or(usize::MAX)
    }

    /// The list records of the first `matches` transactions of a staged
    /// call that `filter` selects, summed; saturating. Walked only when the
    /// call's cap is tight ([`Reserve`]).
    #[cold]
    #[inline(never)]
    fn staged_lists<Tx: TransactionWithMeta>(
        filter: &Filter,
        txs: &[Tx],
        results: &[TransactionProcessingResult],
        matches: u64,
    ) -> usize {
        let mut found = 0u64;
        let mut lists = 0usize;
        for (tx, result) in txs.iter().zip(results) {
            if found >= matches {
                break;
            }
            let Some(processed) = result.processed_transaction() else {
                continue;
            };
            if tx.is_simple_vote_transaction() || !selects(filter, tx, processed) {
                continue;
            }
            found = found.saturating_add(1);
            lists = lists.saturating_add(list_record(tx, processed));
        }
        lists
    }

    /// What a commit call keeps back of `max_commit_call_bytes` for the
    /// matches after the one being planned (design 35).
    ///
    /// When the list records ([`list_record`]) of all its matches fit the
    /// cap together, the call keeps back the list record of every later
    /// match: each record then has room for its own, so the cap takes
    /// nothing but account data and no record of the call is
    /// `WRITES_TRUNCATED` or `BODY_OMITTED` for it. Otherwise it keeps one
    /// floor record each ([`call_record_cap`]).
    ///
    /// The exact lists are walked only when the cap is tight. While
    /// [`LIST_BOUND`] for every later match still leaves a record all it
    /// asks for, or all the ring carries, the result is the same and one
    /// multiplication decides it ([`Reserve::Bound`]).
    ///
    /// Every cap is at most the floor reserve's, and below the floor
    /// record a transaction gets the floor record, so a call still
    /// publishes at most `max(cap, 160 × matches)` bytes. No allocation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Reserve {
        /// The lists do not fit: one floor record for each later match.
        Floors,
        /// The lists fit, by [`LIST_BOUND`] for each match; not walked.
        Bound,
        /// The lists fit: the list records of the matches not yet planned,
        /// summed.
        Lists(usize),
    }

    impl Reserve {
        /// For a call of `matching` matches under `cap`; `lists` is the sum
        /// of all their list records, walked only if [`LIST_BOUND`] for each
        /// does not fit `cap` and a floor record for each does.
        #[inline(always)]
        fn of(cap: usize, matching: u64, lists: impl FnOnce() -> usize) -> Self {
            if reserved(matching, LIST_BOUND) <= cap {
                Self::Bound
            } else if reserved(matching, FLOOR_RECORD) > cap {
                Self::Floors
            } else {
                match lists() {
                    lists if lists <= cap => Self::Lists(lists),
                    _ => Self::Floors,
                }
            }
        }

        /// The largest record (header included) the next match may have,
        /// `later` matches after it and `call_left` bytes of the cap left;
        /// `list` is its own list record, taken only in [`Self::Lists`].
        /// Under [`Self::Bound`] the result may be less than the lists
        /// allow: see [`Self::is_loose`].
        #[inline(always)]
        fn cap(&mut self, call_left: usize, later: u64, list: impl FnOnce() -> usize) -> usize {
            match self {
                Self::Floors => call_record_cap(call_left, later),
                Self::Bound => {
                    call_left.saturating_sub(reserved(later, LIST_BOUND)) & RECORD_ALIGN_MASK
                }
                Self::Lists(lists) => {
                    *lists = lists.saturating_sub(list());
                    Self::within(call_left, later, *lists)
                }
            }
        }

        /// What is left after `lists`, never more than after a floor record
        /// for each later match; rounded down to 16.
        #[inline(always)]
        fn within(call_left: usize, later: u64, lists: usize) -> usize {
            call_left.saturating_sub(lists.max(reserved(later, FLOOR_RECORD))) & RECORD_ALIGN_MASK
        }

        /// The body limit of a record under `call_cap` and the ring's
        /// `ring_record`; `None` for the forced floor record: an exhausted
        /// cap, which is at or below the floor record when floors are kept
        /// back, and below it when lists are (a list record is at least the
        /// floor record, so that is no cut).
        #[inline(always)]
        fn body(&self, call_cap: usize, ring_record: usize) -> Option<usize> {
            let floor = match self {
                Self::Floors => call_cap <= FLOOR_RECORD,
                Self::Bound => false,
                Self::Lists(_) => call_cap < FLOOR_RECORD,
            };
            (!floor).then(|| call_cap.min(ring_record).saturating_sub(RECORD_HEADER))
        }

        /// Whether a record cut under `call_cap` may owe the cut to
        /// [`LIST_BOUND`] instead of the lists: then the caller walks the
        /// later lists and plans again under [`Self::tighten`].
        #[inline(always)]
        fn is_loose(&self, call_cap: usize, ring_record: usize) -> bool {
            matches!(self, Self::Bound) && call_cap < ring_record.max(FLOOR_RECORD)
        }

        /// From [`Self::Bound`] to the exact reserve: `list` is the list
        /// record of the match being planned and `lists` the sum of those
        /// of the `later` matches after it. Returns that one's cap.
        ///
        /// Together they are within `call_left` whenever every list is
        /// within [`LIST_BOUND`], which the records before this one left
        /// for each. If they are not, a list is beyond the bound and the
        /// lists do not fit: the rest of the call keeps one floor record
        /// for each later match, as before the lists were kept.
        #[cold]
        fn tighten(&mut self, call_left: usize, later: u64, list: usize, lists: usize) -> usize {
            if list.saturating_add(lists) > call_left {
                *self = Self::Floors;
                return call_record_cap(call_left, later);
            }
            *self = Self::Lists(lists);
            Self::within(call_left, later, lists)
        }
    }

    #[cfg(test)]
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::panic
    )]
    mod record_cap_tests {
        use super::*;

        #[test]
        fn floor_is_the_tx_commit_summary() {
            assert_eq!(
                record_len(TxCommit::SIZE).map(|len| len as usize),
                Some(FLOOR_RECORD)
            );
        }

        /// Rounded down to 16, and one floor kept per later match before
        /// anything is spent on this one.
        #[test]
        fn caps_align_reserve_later_floors_and_saturate() {
            assert_eq!(call_record_cap(0, 0), 0);
            assert_eq!(call_record_cap(159, 0), 144);
            assert_eq!(call_record_cap(160, 0), 160);
            assert_eq!(call_record_cap(175, 0), 160);
            assert_eq!(call_record_cap(176, 0), 176);
            assert_eq!(call_record_cap(1 << 20, 0), 1 << 20);
            // Two later matches keep 320 bytes back.
            assert_eq!(call_record_cap(1000, 2), 672);
            assert_eq!(call_record_cap(480, 2), 160);
            assert_eq!(call_record_cap(479, 2), 144);
            assert_eq!(call_record_cap(usize::MAX, u64::MAX), 0);
        }

        const MIB: usize = 1 << 20;

        /// Which reserve a call gets, and that the lists are walked only
        /// between the two constant comparisons.
        #[test]
        fn the_reserve_is_chosen_once_per_call() {
            let unwalked = || -> usize { panic!("the lists were walked") };
            // A full banking batch at the default cap, and nothing at all.
            assert_eq!(64 * LIST_BOUND, MIB);
            assert_eq!(Reserve::of(MIB, 64, unwalked), Reserve::Bound);
            assert_eq!(Reserve::of(0, 0, unwalked), Reserve::Bound);
            assert_eq!(Reserve::of(LIST_BOUND, 1, unwalked), Reserve::Bound);
            // Not even a floor record each.
            assert_eq!(Reserve::of(0, 1, unwalked), Reserve::Floors);
            assert_eq!(Reserve::of(159, 1, unwalked), Reserve::Floors);
            assert_eq!(Reserve::of(MIB, 6_554, unwalked), Reserve::Floors);
            // Between the two the lists decide.
            assert_eq!(Reserve::of(MIB, 65, || MIB), Reserve::Lists(MIB));
            assert_eq!(Reserve::of(MIB, 65, || MIB + 16), Reserve::Floors);
            assert_eq!(Reserve::of(160, 1, || 160), Reserve::Lists(160));
            assert_eq!(Reserve::of(160, 1, || 512), Reserve::Floors);
            assert_eq!(Reserve::of(1_024, 2, || 1_024), Reserve::Lists(1_024));
            assert_eq!(Reserve::of(1_023, 2, || 1_024), Reserve::Floors);
        }

        /// The caps of each reserve, and the forced floor.
        #[test]
        fn each_reserve_keeps_back_what_it_says() {
            let unused = || -> usize { panic!("the list was taken") };
            let mut floors = Reserve::Floors;
            assert_eq!(floors.cap(1_000, 2, unused), 672);
            assert_eq!(floors.body(160, 4_096), None);
            assert_eq!(floors.body(176, 4_096), Some(160));
            assert!(!floors.is_loose(0, 4_096));

            let mut bound = Reserve::Bound;
            assert_eq!(bound.cap(MIB, 63, unused), LIST_BOUND);
            assert_eq!(bound.cap(MIB - 15, 63, unused), LIST_BOUND - 16);
            assert_eq!(bound.cap(MIB, 0, unused), MIB);
            assert_eq!(bound.cap(LIST_BOUND, 2, unused), 0);
            assert_eq!(bound, Reserve::Bound);
            // Never the floor before the lists are known, and loose only
            // below what the ring carries.
            assert_eq!(bound.body(0, 4_096), Some(0));
            assert_eq!(bound.body(MIB, 4_096), Some(4_080));
            assert!(bound.is_loose(4_080, 4_096));
            assert!(!bound.is_loose(4_096, 4_096));
            assert!(bound.is_loose(144, 16));
            // The later lists exactly: 3 x 512 after this one.
            assert_eq!(bound.tighten(4_000, 3, 512, 1_536), 2_464);
            assert_eq!(bound, Reserve::Lists(1_536));
            assert!(!bound.is_loose(0, 4_096));

            // Each match's own list leaves the sum as it is planned.
            let mut lists = Reserve::Lists(1_536);
            assert_eq!(lists.cap(1_536, 2, || 512), 512);
            assert_eq!(lists, Reserve::Lists(1_024));
            assert_eq!(lists.cap(1_024 + 100, 1, || 512), 608);
            assert_eq!(lists.cap(512, 0, || 512), 512);
            assert_eq!(lists, Reserve::Lists(0));
            // A list record of exactly the floor is planned, not forced.
            assert_eq!(lists.body(160, 4_096), Some(144));
            assert_eq!(lists.body(144, 4_096), None);
            // Never more than the floor reserve leaves, whatever the sum.
            assert_eq!(Reserve::Lists(100).cap(1_000, 2, || 100), 672);
            assert_eq!(Reserve::Bound.tighten(1_000, 2, 160, 0), 672);
            // This list and the later ones are what is left: they fit.
            let mut bound = Reserve::Bound;
            assert_eq!(bound.tighten(4_000, 3, 512, 3_488), 512);
            assert_eq!(bound, Reserve::Lists(3_488));
            // 16 bytes more do not: floors from here.
            let mut bound = Reserve::Bound;
            assert_eq!(bound.tighten(4_000, 3, 512, 3_504), 3_520);
            assert_eq!(bound, Reserve::Floors);
            assert_eq!(
                Reserve::Bound.tighten(4_000, 3, usize::MAX, usize::MAX),
                3_520
            );
        }

        /// One simulated record: `list` bytes without data, `want` with all
        /// of it, both whole records. What it is charged within `body`
        /// (`None`: the forced floor) and whether it kept its list.
        fn charged(body: Option<usize>, list: usize, want: usize) -> (usize, bool) {
            let Some(body) = body else {
                return (FLOOR_RECORD, false);
            };
            let room = (body + RECORD_HEADER) & RECORD_ALIGN_MASK;
            if room >= want {
                (want, true)
            } else if room >= list {
                (room, true)
            } else {
                (room.max(FLOOR_RECORD), false)
            }
        }

        /// A call through `Reserve` as the routes drive it. Returns each
        /// record's charge and whether it kept its list.
        fn simulate(
            cap: usize,
            ring_record: usize,
            records: &[(usize, usize)],
        ) -> Vec<(usize, bool)> {
            let lists = |from: usize| records[from..].iter().map(|r| r.0).sum::<usize>();
            let matching = records.len() as u64;
            let mut reserve = Reserve::of(cap, matching, || lists(0));
            let mut call_left = cap;
            records
                .iter()
                .enumerate()
                .map(|(index, &(list, want))| {
                    let later = matching - 1 - index as u64;
                    let call_cap = reserve.cap(call_left, later, || list);
                    let mut got = charged(reserve.body(call_cap, ring_record), list, want);
                    if got.0 < want && reserve.is_loose(call_cap, ring_record) {
                        let call_cap = reserve.tighten(call_left, later, list, lists(index + 1));
                        got = charged(reserve.body(call_cap, ring_record), list, want);
                    }
                    call_left = call_left.saturating_sub(got.0);
                    got
                })
                .collect()
        }

        /// The same call with the lists summed before the first record and
        /// no constant bound: the definition.
        fn reference(
            cap: usize,
            ring_record: usize,
            records: &[(usize, usize)],
        ) -> Vec<(usize, bool)> {
            let matching = records.len();
            let fit = records.iter().map(|r| r.0).sum::<usize>() <= cap;
            let mut call_left = cap;
            records
                .iter()
                .enumerate()
                .map(|(index, &(list, want))| {
                    let later = matching - 1 - index;
                    let kept = if fit {
                        records[index + 1..].iter().map(|r| r.0).sum::<usize>()
                    } else {
                        later * FLOOR_RECORD
                    };
                    let call_cap = call_left.saturating_sub(kept) & RECORD_ALIGN_MASK;
                    let floor = if fit {
                        call_cap < FLOOR_RECORD
                    } else {
                        call_cap <= FLOOR_RECORD
                    };
                    let body = (!floor).then(|| call_cap.min(ring_record) - RECORD_HEADER);
                    let got = charged(body, list, want);
                    call_left = call_left.saturating_sub(got.0);
                    got
                })
                .collect()
        }

        /// Random calls. With every list within [`LIST_BOUND`] the routes'
        /// reserve gives the definition's records, so the constant bound
        /// changes nothing; when the lists fit the cap no record loses its
        /// list to the call; and always the bytes of a call are at most
        /// `max(cap, 160 × matches)`, also with lists beyond the bound.
        #[test]
        fn the_reserve_is_the_definition_and_never_passes_the_limit() {
            let mut state = 0x9e37_79b9_7f4a_7c15u64;
            let mut next = |below: usize| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                ((state >> 33) as usize) % below
            };
            let (mut fitting, mut cut_under_bound, mut over_bound) = (0, 0, 0);
            let mut unfit_over_bound = 0;
            for trial in 0..200_000 {
                let matching = 1 + next(if trial % 8 == 0 { 300 } else { 70 });
                let beyond = trial % 5 == 0;
                let max_list = match trial % 3 {
                    0 => 512,
                    1 => 2_048,
                    _ if beyond => 4 * LIST_BOUND,
                    _ => LIST_BOUND,
                };
                let max_data = [1usize, 600, 70_000, 300_000][next(4)];
                let records = (0..matching)
                    .map(|_| {
                        let list = FLOOR_RECORD + 16 * next((max_list - FLOOR_RECORD) / 16 + 1);
                        (list, list + 16 * next(max_data.div_ceil(16)))
                    })
                    .collect::<Vec<_>>();
                let lists = records.iter().map(|r| r.0).sum::<usize>();
                let wants = records.iter().map(|r| r.1).sum::<usize>();
                let cap = match next(6) {
                    0 => next(4 * MIB),
                    1 => MIB,
                    2 => lists.saturating_sub(next(64)),
                    3 => lists + next(64),
                    4 => next(wants + 1),
                    _ => [0, 159, 160, 161, matching * 160][next(5)],
                };
                let ring_record = [160, 4_096, 262_144][next(3)];
                let got = simulate(cap, ring_record, &records);
                let context = (trial, cap, ring_record, matching);
                let bytes = got.iter().map(|r| r.0).sum::<usize>();
                assert!(bytes <= cap.max(matching * FLOOR_RECORD), "{context:?}");
                if records.iter().any(|r| r.0 > LIST_BOUND) {
                    over_bound += 1;
                    // Lists that do not fit are cut as before, also when a
                    // list beyond the bound shows it only at the first cut.
                    if lists > cap {
                        unfit_over_bound += 1;
                        assert_eq!(got, reference(cap, ring_record, &records), "{context:?}");
                    }
                    continue;
                }
                assert_eq!(got, reference(cap, ring_record, &records), "{context:?}");
                if lists <= cap {
                    fitting += 1;
                    let bound = Reserve::of(cap, matching as u64, || lists) == Reserve::Bound;
                    cut_under_bound += usize::from(bound && bytes < wants);
                    for (index, (kept, record)) in got.iter().zip(&records).enumerate() {
                        assert!(
                            kept.1 || ring_record < record.0,
                            "{context:?}: record {index} lost its list"
                        );
                    }
                }
            }
            // The cases are there.
            assert!(fitting > 20_000 && cut_under_bound > 5_000 && over_bound > 5_000);
            assert!(unfit_over_bound > 2_000, "{unfit_over_bound}");
        }

        /// A full batch of lists beyond [`LIST_BOUND`] (a raised account
        /// lock limit) that do not fit the default cap: 64 of 20,480 bytes.
        /// The constant bound is chosen, the first record is cut under it,
        /// and the exact sum shows that the lists do not fit. The call is
        /// then cut as before the lists were kept: the first records whole
        /// and the last ones without their lists, not the reverse.
        #[test]
        fn lists_beyond_the_bound_that_do_not_fit_are_cut_as_before() {
            const LIST: usize = 20_480;
            let records = [(LIST, LIST); 64];
            assert_eq!(Reserve::of(MIB, 64, || unreachable!()), Reserve::Bound);
            const { assert!(64 * LIST > MIB) };
            let got = simulate(MIB, 262_144, &records);
            // 160 bytes for each later match: 51 whole records, then what
            // is left of the cap, then floor records.
            let mut want = vec![(LIST, true); 51];
            want.push((MIB - 51 * LIST - 12 * FLOOR_RECORD, false));
            want.resize(64, (FLOOR_RECORD, false));
            assert_eq!(got, want);
            assert_eq!(got, reference(MIB, 262_144, &records));
            // With data to give up as well.
            let records = [(LIST, LIST + 4_096); 64];
            assert_eq!(
                simulate(MIB, 262_144, &records),
                reference(MIB, 262_144, &records)
            );
        }
    }

    /// Whether `filter` selects a transaction (design 5.5): a static or
    /// loaded account key is a subscribed owner program or account, or a
    /// stored account's owner is a subscribed owner program.
    fn selects<Tx: SVMMessage>(filter: &Filter, tx: &Tx, processed: &ProcessedTransaction) -> bool {
        if tx
            .account_keys()
            .iter()
            .any(|key| filter.matches_key(key.as_array()))
        {
            return true;
        }
        let mut owner = false;
        visit_stored_accounts(tx, processed, |_, account| {
            if !owner && filter.is_owner_program(account.owner().as_array()) {
                owner = true;
            }
        });
        owner
    }

    /// Which layers of a `TX_COMMIT` a record body of `max_body` bytes
    /// keeps (design 21.2: account data is given up first, then the body,
    /// then entries from the end of the store order). Monotonic: as
    /// `max_body` shrinks, the data budget, then the body, then the entry
    /// count only decrease; a layer once given up never comes back.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Stages {
        /// Entries kept, the first in store order.
        writes: u16,
        writes_truncated: bool,
        /// The encodable body is kept.
        body: bool,
        /// Padded data bytes the kept entries may use, in store order.
        data_budget: usize,
    }

    impl Stages {
        /// `entries` stored accounts, and `body_len` the exact body length
        /// (`None`: the message cannot be represented, so the body is
        /// omitted whatever the room and is not a layer given up for it).
        ///
        /// (a) The fixed part, every entry and the body fit: what is left is
        /// the data budget. (b) Every entry fits but not the encodable body:
        /// no body and no data, even if room is left. (c) Not every entry
        /// fits: the longest store-order prefix of entries that does,
        /// `WRITES_TRUNCATED`, no body and no data. An unrepresentable body
        /// leaves (a) with every entry and the remaining room for data.
        fn within(max_body: usize, entries: usize, body_len: Option<usize>) -> Self {
            let meta = entries
                .checked_mul(AccountWrite::SIZE)
                .and_then(|entries| entries.checked_add(TxCommit::SIZE));
            match (meta, u16::try_from(entries)) {
                (Some(meta), Ok(writes)) if meta <= max_body => {
                    let left = max_body.saturating_sub(meta);
                    let (body, data_budget) = match body_len {
                        Some(len) if len <= left => (true, left.saturating_sub(len)),
                        Some(_) => (false, 0),
                        None => (false, left),
                    };
                    Self {
                        writes,
                        writes_truncated: false,
                        body,
                        data_budget,
                    }
                }
                _ => {
                    let fit = max_body
                        .saturating_sub(TxCommit::SIZE)
                        .checked_div(AccountWrite::SIZE)
                        .unwrap_or(0)
                        .min(entries);
                    Self {
                        writes: u16::try_from(fit).unwrap_or(u16::MAX),
                        writes_truncated: true,
                        body: false,
                        data_budget: 0,
                    }
                }
            }
        }
    }

    #[cfg(test)]
    #[allow(clippy::arithmetic_side_effects)]
    mod stages_tests {
        use super::*;

        const BODY: usize = 176;

        fn stages(max_body: usize, entries: usize, body: Option<usize>) -> Stages {
            Stages::within(max_body, entries, body)
        }

        #[test]
        fn every_layer_kept_while_it_fits() {
            // 144 + 2 × 88 + 176 = 496.
            assert_eq!(
                stages(1008, 2, Some(BODY)),
                Stages {
                    writes: 2,
                    writes_truncated: false,
                    body: true,
                    data_budget: 512,
                }
            );
            assert_eq!(stages(496, 2, Some(BODY)).data_budget, 0);
            assert!(stages(496, 2, Some(BODY)).body);
        }

        /// One byte short of metadata and body: no body, and no data
        /// though 175 bytes are left.
        #[test]
        fn a_body_given_up_for_room_takes_the_data_with_it() {
            assert_eq!(
                stages(495, 2, Some(BODY)),
                Stages {
                    writes: 2,
                    writes_truncated: false,
                    body: false,
                    data_budget: 0,
                }
            );
            assert_eq!(stages(320, 2, Some(BODY)).data_budget, 0);
        }

        /// Entries given up: no body and no data, whatever is left.
        #[test]
        fn entries_given_up_take_body_and_data_with_them() {
            assert_eq!(
                stages(319, 2, Some(BODY)),
                Stages {
                    writes: 1,
                    writes_truncated: true,
                    body: false,
                    data_budget: 0,
                }
            );
            // 144 + 88 = 232 and 87 bytes left: still no body or data.
            assert_eq!(stages(319, 2, Some(8)).data_budget, 0);
            assert!(!stages(319, 2, Some(8)).body);
            assert_eq!(stages(231, 2, Some(BODY)).writes, 0);
            assert_eq!(stages(144, 2, None).writes, 0);
        }

        /// A message the wire cannot carry is not given up for room: the
        /// room it would have used goes to data.
        #[test]
        fn an_unrepresentable_body_leaves_room_to_the_data() {
            assert_eq!(
                stages(495, 2, None),
                Stages {
                    writes: 2,
                    writes_truncated: false,
                    body: false,
                    data_budget: 175,
                }
            );
            assert!(stages(319, 2, None).writes_truncated);
            assert_eq!(stages(319, 2, None).data_budget, 0);
        }

        /// No stored account: never `WRITES_TRUNCATED`, the body only
        /// while it fits.
        #[test]
        fn a_transaction_without_writes_only_loses_its_body() {
            for max_body in [144, 145, 319, 320, 4096] {
                let got = stages(max_body, 0, Some(BODY));
                assert!(!got.writes_truncated, "{max_body}");
                assert_eq!(got.writes, 0);
                assert_eq!(got.body, max_body >= 320, "{max_body}");
            }
        }

        /// As the limit shrinks the data budget, then the body, then the
        /// entries only decrease, for every body kind and entry count.
        #[test]
        fn shedding_is_monotonic() {
            for entries in [0usize, 1, 2, 7] {
                for body in [Some(BODY), Some(8), None] {
                    let mut previous = stages(1 << 16, entries, body);
                    for max_body in (TxCommit::SIZE..1 << 16).rev() {
                        let got = stages(max_body, entries, body);
                        let context = (entries, body, max_body);
                        assert!(got.data_budget <= previous.data_budget, "{context:?}");
                        assert!(got.writes <= previous.writes, "{context:?}");
                        assert!(previous.body || !got.body, "{context:?}");
                        assert!(!previous.writes_truncated || got.writes_truncated);
                        if got.writes_truncated {
                            assert!(!got.body && got.data_budget == 0, "{context:?}");
                        }
                        if body.is_some() && !got.body {
                            assert_eq!(got.data_budget, 0, "{context:?}");
                        }
                        previous = got;
                    }
                }
            }
        }

        #[test]
        fn counts_beyond_the_wire_width_are_truncated() {
            let got = stages(usize::MAX, usize::from(u16::MAX) + 1, Some(BODY));
            assert!(got.writes_truncated);
            assert_eq!(got.writes, u16::MAX);
            assert_eq!(stages(usize::MAX, usize::MAX, None).writes, u16::MAX);
        }
    }

    /// The layout of one `TX_COMMIT` record, decided before anything is
    /// reserved, within a record body of at most `max_body` bytes (the
    /// ring's and the call's limits). Every byte counts: the fixed part,
    /// each listed account's 88-byte entry, the body and the padded data.
    /// The layers kept are [`Stages::within`] (design 21.2); below them is
    /// the floor record ([`Plan::floor`]).
    #[derive(Clone, Copy)]
    struct Plan {
        writes: u16,
        writes_truncated: bool,
        body: Option<TxBody>,
        /// Padded data bytes the accounts may use, in store order.
        data_budget: usize,
        /// Exact record body length.
        total: usize,
        /// The record carries a truncation or omission flag.
        truncated: bool,
        /// The forced floor summary of an exhausted call cap.
        floor: bool,
        /// Exact encoded length of `body` ([`body_layout`]), 0 without one:
        /// what the windowed route announces to its encoder.
        body_len: usize,
    }

    impl Plan {
        /// The floor record of design 21.3: the 144-byte fixed part only
        /// (160 bytes with the header), `BODY_OMITTED | WRITES_TRUNCATED`
        /// and no entries, for every transaction whatever it stored, even
        /// none: the call's cap had no room for more, so the entries are
        /// not known to the consumer, which treats the bank as it would a
        /// loss (21.4).
        fn floor() -> Self {
            Self {
                writes: 0,
                writes_truncated: true,
                body: None,
                data_budget: 0,
                total: TxCommit::SIZE,
                truncated: true,
                floor: true,
                body_len: 0,
            }
        }

        /// A record within `max_body` (at least the fixed part: admission
        /// keeps every ring at 144 or more), its layers chosen by
        /// [`Stages::within`]. A transaction that stored nothing is never
        /// marked `WRITES_TRUNCATED` here. Two passes over the stored
        /// accounts, no allocation.
        fn new<Tx: SVMMessage>(
            filter: &Filter,
            tx: &Tx,
            processed: &ProcessedTransaction,
            max_body: usize,
        ) -> Self {
            let mut entries = 0usize;
            visit_stored_accounts(tx, processed, |_, _| {
                entries = entries.saturating_add(1);
            });
            let body = body_layout(tx);
            let stages = Stages::within(max_body, entries, body.map(|(_, len)| len));
            let body = body.filter(|_| stages.body);
            let body_len = body.map_or(0, |(_, len)| len);
            let mut avail = stages.data_budget;
            let mut data = 0usize;
            let mut data_truncated = false;
            let mut seen = 0u16;
            visit_stored_accounts(tx, processed, |pubkey, account| {
                if seen >= stages.writes {
                    return;
                }
                seen = seen.saturating_add(1);
                // With no data budget (stages b and c) a selected account
                // with data copies nothing and is `DATA_TRUNCATED`.
                let shaped = shape(filter, pubkey, account, avail);
                avail = avail.saturating_sub(shaped.cost);
                data = data.saturating_add(shaped.cost);
                data_truncated |= shaped.truncated;
            });
            let meta = TxCommit::SIZE
                .saturating_add(usize::from(stages.writes).saturating_mul(AccountWrite::SIZE));
            Self {
                writes: stages.writes,
                writes_truncated: stages.writes_truncated,
                body: body.map(|(fixed, _)| fixed),
                data_budget: stages.data_budget,
                total: meta.saturating_add(body_len).saturating_add(data),
                truncated: stages.writes_truncated || body.is_none() || data_truncated,
                floor: false,
                body_len,
            }
        }

        /// Encodes the record into `out` as planned. Returns its length.
        /// The plan's sizes are the exact encoded ones ([`body_layout`] and
        /// [`shape`]), so everything planned fits `out`: the encoder's own
        /// omission of a body or an entry that does not fit is a defensive
        /// fallback no budget can reach.
        fn encode<Tx: SVMMessage>(
            &self,
            filter: &Filter,
            tx: &Tx,
            processed: &ProcessedTransaction,
            fixed: &TxCommit,
            out: &mut [u8],
        ) -> Option<usize> {
            let mut encoder = TxCommitEncoder::new(out, fixed).ok()?;
            if let Some(body) = &self.body {
                // On failure the record goes out with `BODY_OMITTED`.
                let _ = encoder.body(body, |body| fill_body(tx, body));
            }
            let mut avail = self.data_budget;
            let mut seen = 0u16;
            let mut dropped = false;
            visit_stored_accounts(tx, processed, |pubkey, account| {
                if seen >= self.writes || dropped {
                    return;
                }
                seen = seen.saturating_add(1);
                let shaped = shape(filter, pubkey, account, avail);
                avail = avail.saturating_sub(shaped.cost);
                if encoder.write(&shaped.fixed, shaped.data).is_err() {
                    dropped = true;
                }
            });
            if self.writes_truncated || dropped {
                encoder.mark_writes_truncated();
            }
            encoder.finish().ok()
        }
    }

    /// The resolved message as the runtime saw it (design 5.1, 18): the fixed
    /// `TxBody` and the body's exact encoded length, or `None` if this
    /// message cannot be represented (unknown version, counts beyond the wire
    /// widths). A V1 message is its resolved projection only: its inline
    /// configuration is not carried (the record has the effective
    /// compute-unit price) and no extension section is written.
    fn body_layout<Tx: SVMMessage>(tx: &Tx) -> Option<(TxBody, usize)> {
        let version = match tx.version() {
            TransactionVersion::Legacy(_) => TxVersion::Legacy,
            TransactionVersion::Number(0) => TxVersion::V0,
            TransactionVersion::Number(1) => TxVersion::V1,
            TransactionVersion::Number(_) => return None,
        };
        let num_static = tx.static_account_keys().len();
        let mut loaded_writable = 0usize;
        let mut loaded_readonly = 0usize;
        let mut lookups = 0usize;
        for lookup in tx.message_address_table_lookups() {
            loaded_writable = loaded_writable.checked_add(lookup.writable_indexes.len())?;
            loaded_readonly = loaded_readonly.checked_add(lookup.readonly_indexes.len())?;
            lookups = lookups.checked_add(1)?;
        }
        let num_keys = tx.account_keys().len();
        if num_static
            .checked_add(loaded_writable)?
            .checked_add(loaded_readonly)?
            != num_keys
        {
            return None;
        }
        let fixed = TxBody {
            recent_blockhash: tx.recent_blockhash().to_bytes(),
            version: version.to_wire(),
            num_signers: u8::try_from(tx.num_transaction_signatures()).ok()?,
            num_lookup_tables: u8::try_from(lookups).ok()?,
            num_static_keys: u16::try_from(num_static).ok()?,
            num_loaded_writable: u16::try_from(loaded_writable).ok()?,
            num_loaded_readonly: u16::try_from(loaded_readonly).ok()?,
            num_instructions: u16::try_from(tx.num_instructions()).ok()?,
            ..TxBody::ZERO
        };
        if u16::from(fixed.num_signers) > fixed.num_static_keys {
            return None;
        }
        // Fixed part, keys, lookup table keys and the writable bitmap, padded
        // to 8; then each instruction (header, u16 indexes, data) padded to 8.
        let mut len = TxBody::SIZE
            .checked_add(num_keys.checked_mul(32)?)?
            .checked_add(lookups.checked_mul(32)?)?
            .checked_add(num_keys.div_ceil(8))?
            .checked_next_multiple_of(8)?;
        let mut instructions = 0usize;
        for instruction in tx.instructions_iter() {
            let instruction_len = 8usize
                .checked_add(instruction.accounts.len().checked_mul(2)?)?
                .checked_add(instruction.data.len())?
                .checked_next_multiple_of(8)?;
            len = len.checked_add(instruction_len)?;
            instructions = instructions.checked_add(1)?;
        }
        if instructions != usize::from(fixed.num_instructions) {
            return None;
        }
        Some((fixed, len))
    }

    fn fill_body<Tx: SVMMessage>(
        tx: &Tx,
        body: &mut TxBodyEncoder<'_, '_>,
    ) -> Result<(), WireError> {
        for (index, key) in tx.account_keys().iter().enumerate() {
            body.key(key.as_array(), tx.is_writable(index))?;
        }
        for lookup in tx.message_address_table_lookups() {
            body.lookup_table_key(lookup.account_key.as_array())?;
        }
        for instruction in tx.instructions_iter() {
            body.instruction(
                u16::from(instruction.program_id_index),
                instruction.accounts.iter().map(|index| u16::from(*index)),
                instruction.data,
            )?;
        }
        Ok(())
    }

    /// The committed status of a processed transaction, borrowed.
    fn status(processed: &ProcessedTransaction) -> Option<&TransactionError> {
        match processed {
            ProcessedTransaction::Executed(executed) => {
                executed.execution_details.status.as_ref().err()
            }
            ProcessedTransaction::FeesOnly(fees_only) => Some(&fees_only.load_error),
            ProcessedTransaction::NoOp(no_op) => Some(&no_op.validation_error),
        }
    }

    /// `(err_code, err_ix, err_custom)` of `TX_COMMIT`: 0 for success, else
    /// the `TransactionError` discriminant + 1 in declaration order
    /// (solana-transaction-error 4.1.0). A variant added later maps to
    /// `u32::MAX` until it is listed here.
    pub(crate) fn error_fields(error: Option<&TransactionError>) -> (u32, u8, u32) {
        let Some(error) = error else {
            return (0, ERR_IX_NONE, 0);
        };
        let code = match error {
            TransactionError::AccountInUse => 1,
            TransactionError::AccountLoadedTwice => 2,
            TransactionError::AccountNotFound => 3,
            TransactionError::ProgramAccountNotFound => 4,
            TransactionError::InsufficientFundsForFee => 5,
            TransactionError::InvalidAccountForFee => 6,
            TransactionError::AlreadyProcessed => 7,
            TransactionError::BlockhashNotFound => 8,
            TransactionError::InstructionError(..) => 9,
            TransactionError::CallChainTooDeep => 10,
            TransactionError::MissingSignatureForFee => 11,
            TransactionError::InvalidAccountIndex => 12,
            TransactionError::SignatureFailure => 13,
            TransactionError::InvalidProgramForExecution => 14,
            TransactionError::SanitizeFailure => 15,
            TransactionError::ClusterMaintenance => 16,
            TransactionError::AccountBorrowOutstanding => 17,
            TransactionError::WouldExceedMaxBlockCostLimit => 18,
            TransactionError::UnsupportedVersion => 19,
            TransactionError::InvalidWritableAccount => 20,
            TransactionError::WouldExceedMaxAccountCostLimit => 21,
            TransactionError::WouldExceedAccountDataBlockLimit => 22,
            TransactionError::TooManyAccountLocks => 23,
            TransactionError::AddressLookupTableNotFound => 24,
            TransactionError::InvalidAddressLookupTableOwner => 25,
            TransactionError::InvalidAddressLookupTableData => 26,
            TransactionError::InvalidAddressLookupTableIndex => 27,
            TransactionError::InvalidRentPayingAccount => 28,
            TransactionError::WouldExceedMaxVoteCostLimit => 29,
            TransactionError::WouldExceedAccountDataTotalLimit => 30,
            TransactionError::DuplicateInstruction(_) => 31,
            TransactionError::InsufficientFundsForRent { .. } => 32,
            TransactionError::MaxLoadedAccountsDataSizeExceeded => 33,
            TransactionError::InvalidLoadedAccountsDataSizeLimit => 34,
            TransactionError::ResanitizationNeeded => 35,
            TransactionError::ProgramExecutionTemporarilyRestricted { .. } => 36,
            TransactionError::UnbalancedTransaction => 37,
            TransactionError::ProgramCacheHitMaxLimit => 38,
            TransactionError::CommitCancelled => 39,
            TransactionError::BailOut => 40,
            #[allow(unreachable_patterns)]
            _ => u32::MAX,
        };
        match error {
            TransactionError::InstructionError(index, instruction_error) => {
                let custom = match instruction_error {
                    InstructionError::Custom(custom) => *custom,
                    _ => 0,
                };
                (code, *index, custom)
            }
            _ => (code, ERR_IX_NONE, 0),
        }
    }
}

#[cfg(not(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    target_endian = "little"
)))]
mod unsupported {
    use {
        super::TransactionIndexes, crate::bank::BankId, agave_feature_set::FeatureSet,
        solana_accounts_db::storable_accounts::StorableAccounts, solana_clock::Slot,
        solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
        solana_svm::transaction_processing_result::TransactionProcessingResult,
    };

    #[inline(always)]
    pub fn enabled() -> bool {
        false
    }

    pub(crate) fn publish_event(
        _event: super::lifecycle::Event,
        _ids: &super::lifecycle::BankIds,
    ) -> bool {
        false
    }

    pub(crate) fn standalone_store<'a, S, F>(
        _slot: Slot,
        _bank_id: BankId,
        _accounts: &S,
        _store: &mut Option<F>,
    ) where
        S: StorableAccounts<'a>,
        F: FnOnce(),
    {
    }

    pub(crate) fn publish_commits<Tx: TransactionWithMeta>(
        _slot: Slot,
        _bank_id: BankId,
        _feature_set: &FeatureSet,
        _txs: &[Tx],
        _results: &[TransactionProcessingResult],
        _indexes: TransactionIndexes<'_>,
    ) {
    }
}
