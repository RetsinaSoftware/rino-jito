//! Reads the private state of the frozen `AccountVersions`.

use {
    super::{AccountState, AccountVersions, Pubkey, Version},
    crate::{
        account_versions as current,
        frozen::view::{AccountView, AnchorView, VersionView},
    },
    std::collections::BTreeMap,
};

pub(crate) fn version(version: &Version) -> VersionView {
    VersionView {
        bank_id: version.bank_id,
        slot: version.slot,
        commit_seq: version.commit_seq,
        state: match &version.state {
            AccountState::Present {
                lamports,
                owner,
                executable,
                data_len,
                data,
            } => current::AccountState::Present {
                lamports: *lamports,
                owner: *owner,
                executable: *executable,
                data_len: *data_len,
                data: data.clone(),
            },
            AccountState::Closed => current::AccountState::Closed,
            AccountState::Missing => current::AccountState::Missing,
        },
        damaged: version.damaged,
        exact: version.exact.map(|read| (read.barrier, read.epoch)),
    }
}

pub(crate) fn account(versions: &AccountVersions, key: &Pubkey) -> Option<AccountView> {
    let account = versions.accounts.get(key)?;
    let current = versions.provenance();
    Some(AccountView {
        base: account.base.as_ref().map(version),
        anchor: account
            .anchor
            .filter(|anchor| anchor.valid(current, versions.losses))
            .map(|anchor| AnchorView {
                bank: anchor.bank,
                read: (anchor.read.barrier, anchor.read.epoch),
                carried: anchor.carried.is_some(),
            }),
        versions: account
            .versions
            .iter()
            .map(|(bank, held)| (*bank, version(held)))
            .collect(),
    })
}

/// The damage markers and the floor below them.
pub(crate) fn damage(versions: &AccountVersions) -> (&BTreeMap<u64, u64>, Option<u64>) {
    (&versions.truncated, versions.truncated_floor)
}
