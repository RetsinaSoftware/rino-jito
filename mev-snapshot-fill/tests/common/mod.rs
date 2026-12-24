//! Archives that the validator's own code makes: a bank of the runtime, its
//! accounts-db and its snapshot writer.
#![allow(dead_code)]

use {
    agave_snapshots::{
        ArchiveFormat, ZstdConfig, snapshot_archive_info::SnapshotArchiveInfoGetter,
        snapshot_config::SnapshotConfig,
    },
    agave_votor_messages::consensus_message::BlockId,
    solana_account::{AccountSharedData, ReadableAccount},
    solana_genesis_config::create_genesis_config,
    solana_leader_schedule::SlotLeader,
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank,
        bank_forks::BankForks,
        snapshot_bank_utils::{
            bank_to_full_snapshot_archive, bank_to_incremental_snapshot_archive,
        },
    },
    std::{
        collections::BTreeMap,
        fs,
        path::PathBuf,
        sync::{Arc, RwLock},
    },
    tempfile::TempDir,
};

pub const HARD_FORK: u64 = 1;

/// A chain of banks and where its archives go.
pub struct Chain {
    pub dir: TempDir,
    pub config: SnapshotConfig,
    forks: Arc<RwLock<BankForks>>,
    pub bank: Arc<Bank>,
}

impl Chain {
    pub fn new(format: ArchiveFormat) -> Self {
        let dir = TempDir::new().unwrap();
        for name in ["banks", "full", "incremental"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        let config = SnapshotConfig {
            full_snapshot_archives_dir: dir.path().join("full"),
            incremental_snapshot_archives_dir: dir.path().join("incremental"),
            bank_snapshots_dir: dir.path().join("banks"),
            archive_format: format,
            ..SnapshotConfig::default()
        };
        let (genesis, _mint) = create_genesis_config(1_000_000_000_000);
        let (bank, forks) = Bank::new_for_tests(&genesis).wrap_with_bank_forks_for_tests();
        bank.register_hard_fork(HARD_FORK);
        bank.fill_bank_with_ticks_for_tests();
        Self {
            dir,
            config,
            forks,
            bank,
        }
    }

    pub fn zstd() -> Self {
        Self::new(ArchiveFormat::TarZstd {
            config: ZstdConfig::default(),
        })
    }

    /// The next bank, with these accounts written in it.
    pub fn next(&mut self, writes: &[(Pubkey, AccountSharedData)]) {
        let slot = self.bank.slot() + 1;
        let bank = Bank::new_from_parent_with_bank_forks(
            self.forks.as_ref(),
            self.bank.clone(),
            SlotLeader::new_unique(),
            slot,
        );
        for (key, account) in writes {
            bank.store_account(key, account);
        }
        bank.fill_bank_with_ticks_for_tests();
        bank.set_block_id(Some(BlockId::default()));
        self.bank = bank;
    }

    pub fn full(&self) -> PathBuf {
        bank_to_full_snapshot_archive(&self.config, &self.bank)
            .unwrap()
            .path()
            .clone()
    }

    pub fn incremental(&self, base: u64) -> PathBuf {
        bank_to_incremental_snapshot_archive(&self.config, &self.bank, base)
            .unwrap()
            .path()
            .clone()
    }

    /// What the bank itself has of the owners.
    pub fn truth(&self, owners: &[Pubkey]) -> BTreeMap<[u8; 32], (Pubkey, u64, Vec<u8>)> {
        owners
            .iter()
            .flat_map(|owner| self.bank.get_program_accounts(owner).unwrap())
            .map(|(key, account)| {
                let value = (
                    *account.owner(),
                    account.lamports(),
                    account.data().to_vec(),
                );
                (key.to_bytes(), value)
            })
            .collect()
    }
}

pub fn account(owner: &Pubkey, lamports: u64, data: &[u8]) -> AccountSharedData {
    AccountSharedData::create_from_existing_shared_data(
        lamports,
        Arc::new(data.to_vec()),
        *owner,
        false,
        u64::MAX,
    )
}

pub fn closed() -> AccountSharedData {
    AccountSharedData::default()
}
