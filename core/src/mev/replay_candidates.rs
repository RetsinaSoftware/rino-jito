//! `DISCARDED` for the child banks `generate_new_bank_forks` creates and its
//! bank forks write section does not insert (design 24.4). A child module of
//! `replay_stage`, so that file keeps upstream's write section as upstream
//! wrote it (`ReplayStage::insert_new_banks`) and nothing else of this.
//!
//! With a session attached, the candidates' ids are copied before the write
//! section (it consumes the banks), and after it has returned and released
//! its guard, on success and on error alike, each candidate bank forks does
//! not hold is reported: below root, slot occupied, parent missing, or
//! dropped by a purge error together with every candidate after it. Without
//! a session, or with no candidate, the write section is called directly:
//! nothing is copied, allocated, locked or published.

use {
    super::{ProgressMap, ReplayStage, ReplayStageError},
    smallvec::SmallVec,
    solana_clock::Slot,
    solana_runtime::{
        bank::Bank,
        bank_forks::BankForks,
        mev::lifecycle::{self, BankIds},
        transaction_execution::TransactionStatusSender,
    },
    std::{collections::HashMap, sync::RwLock},
};

/// Candidates held inline; a larger batch takes one allocation of exactly
/// its size.
pub(super) const INLINE_NEW_BANK_CANDIDATES: usize = 8;

/// The child banks of one `generate_new_bank_forks` call, with their replay
/// offsets, as its write section takes them.
type NewBanks = HashMap<Slot, (Bank, Option<u64>)>;

/// The ids of the candidates, copied before the write section; afterwards,
/// the ones bank forks does not hold.
pub(super) struct NewBankCandidates(pub(super) SmallVec<[BankIds; INLINE_NEW_BANK_CANDIDATES]>);

impl NewBankCandidates {
    /// The ids of every candidate in `new_banks`: inline up to
    /// [`INLINE_NEW_BANK_CANDIDATES`], else in one allocation of exactly
    /// `new_banks.len()`. Takes no lock.
    pub(super) fn snapshot(new_banks: &NewBanks) -> Self {
        let mut candidates = SmallVec::with_capacity(new_banks.len());
        candidates.extend(new_banks.values().filter_map(|(bank, _)| BankIds::of(bank)));
        Self(candidates)
    }

    /// Keeps, in place, the candidates bank forks does not hold: its bank at
    /// the candidate's slot is absent or has another id. Bank ids are never
    /// reused, so a candidate that was inserted is held by its own id. One
    /// short read section; nothing is published or allocated in it.
    pub(super) fn retain_discarded(&mut self, bank_forks: &RwLock<BankForks>) {
        if self.0.is_empty() {
            return;
        }
        // A poisoned lock: another thread panicked under it; nothing is
        // reported, and the caller's own next access fails as before.
        let Ok(forks) = bank_forks.read() else {
            self.0.clear();
            return;
        };
        let banks = forks.banks();
        self.0.retain(|ids| {
            banks
                .get(&ids.slot)
                .is_none_or(|bank| u64::from(bank.bank_id()) != ids.bank_id)
        });
    }
}

/// The write section of `generate_new_bank_forks`, with each candidate it
/// did not insert published `DISCARDED` afterwards when a session is
/// attached.
pub(super) fn insert_new_banks(
    bank_forks: &RwLock<BankForks>,
    new_banks: NewBanks,
    progress: &mut ProgressMap,
    transaction_status_sender: Option<&TransactionStatusSender>,
) -> Result<(), ReplayStageError> {
    insert_new_banks_reporting(
        bank_forks,
        new_banks,
        progress,
        transaction_status_sender,
        |ids| {
            lifecycle::publish(lifecycle::Event::Discarded, ids);
        },
    )
}

/// [`insert_new_banks`] with the report of each discarded candidate given by
/// the caller. `report` runs after the write section's result is in hand,
/// with no bank forks guard held by this thread.
pub(super) fn insert_new_banks_reporting(
    bank_forks: &RwLock<BankForks>,
    new_banks: NewBanks,
    progress: &mut ProgressMap,
    transaction_status_sender: Option<&TransactionStatusSender>,
    mut report: impl FnMut(&BankIds),
) -> Result<(), ReplayStageError> {
    if new_banks.is_empty() || !solana_runtime::mev::enabled() {
        return ReplayStage::insert_new_banks(
            bank_forks,
            new_banks,
            progress,
            transaction_status_sender,
        );
    }
    let mut candidates = NewBankCandidates::snapshot(&new_banks);
    let result =
        ReplayStage::insert_new_banks(bank_forks, new_banks, progress, transaction_status_sender);
    candidates.retain_discarded(bank_forks);
    for ids in &candidates.0 {
        report(ids);
    }
    result
}
