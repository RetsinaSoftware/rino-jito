//! Test-only reference for design 31.2: `BankTree` and `AccountVersions` as
//! they were at an earlier commit, before
//! their cost was made to follow what changed. Never edited, never built
//! into the crate; `account_versions::differential` compares with it.
//!
//! `bank_tree.rs` and `account_versions.rs` are that commit's files up to
//! their tests, with two mechanical changes to the second one: it uses the
//! `BankTree` beside it, and it declares [`account_versions::inspect`]. So
//! the reference shares nothing with the code under test but the wire types
//! and the layout constants.
#![allow(dead_code)]

pub(crate) mod account_versions;
pub(crate) mod bank_tree;

/// The state of one account in a form both implementations are put into.
pub(crate) mod view {
    use crate::account_versions::AccountState;

    /// `(barrier, epoch)` of an exact read.
    pub(crate) type Read = (u64, u64);

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct VersionView {
        pub bank_id: u64,
        pub slot: u64,
        pub commit_seq: u64,
        pub state: AccountState,
        pub damaged: bool,
        pub exact: Option<Read>,
    }

    /// An anchor that still counts. One that does not is never told apart
    /// from none: an anchor does not become valid again.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct AnchorView {
        pub bank: u64,
        pub read: Read,
        /// Whether the next account loss ends it.
        pub carried: bool,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct AccountView {
        pub base: Option<VersionView>,
        pub anchor: Option<AnchorView>,
        /// By bank id, whatever the tree says about the bank.
        pub versions: Vec<(u64, VersionView)>,
    }
}
