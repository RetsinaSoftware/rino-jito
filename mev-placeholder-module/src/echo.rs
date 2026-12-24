//! `echo_inject`: one small transfer per matching leader-origin trigger.
//!
//! The module cannot sign. Transactions come from a [`TxSource`] supplied
//! through [`crate::Placeholder::with_source`]; the exported `mev_create`
//! passes none, so the shipped library never builds or submits a
//! transaction (WP3 has no transaction source and no live submission). With
//! `echo_inject=1` and no source, triggers are counted and skipped.
//!
//! A `TX_COMMIT` is a trigger if its origin is leader banking (1) or a
//! leader bundle (2) and one of its writes is of a configured account or of
//! an account owned by a configured program. It is skipped if:
//!
//! - its origin is an injection (3), the module's own or another's;
//! - its fee payer (the first key) is the source's fee payer, or it has no
//!   body to tell;
//! - its bank is not live (frozen, removed or unknown): nothing can be
//!   recorded there any more;
//! - a matched account is not trusted at the trigger's bank.
//!
//! Every request takes the next `request_id` (1, 2, ...; strictly
//! increasing, also across refusals) and the amount `echo_amount_base +
//! request_id`, so no two requests carry the same amount. When the ids run
//! out, or the amount does not fit a `u64`, nothing is sent. A request
//! targets the trigger's bank and requires the trigger to be committed
//! there.

use {
    crate::{Pubkey, mirror::Mirror, stats::Stats},
    mev_api::{
        abi::Host,
        bank_tree::BankState,
        wire::{
            InjectRequest, InjectResult, MAX_INJECT_TX_BYTES, Origin, REQ_REQUIRE_TRIGGER,
            RequestStatus, TxCommitView,
        },
    },
};

/// What a source gets to build one transfer from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub slot: u64,
    pub bank_id: u64,
    pub commit_seq: u64,
    pub signature: [u8; 64],
    pub fee_payer: Pubkey,
    pub request_id: u64,
    /// Lamports to transfer; unique per request.
    pub amount: u64,
}

/// Builds signed transfers. Supplied by a test or a later work package;
/// never by the shipped library.
pub trait TxSource: Send {
    /// The fee payer of every transaction this source builds.
    fn fee_payer(&self) -> Pubkey;

    /// A signed wire transaction (at most 1232 bytes) transferring
    /// `trigger.amount` lamports, or `None` to skip this trigger.
    fn transfer(&mut self, trigger: &Trigger) -> Option<Vec<u8>>;
}

pub struct Echo {
    enabled: bool,
    source: Option<Box<dyn TxSource>>,
    amount_base: u64,
    /// The last `request_id` used; 0 before the first.
    last_request_id: u64,
}

impl Echo {
    pub fn new(enabled: bool, amount_base: u64, source: Option<Box<dyn TxSource>>) -> Self {
        Self {
            enabled,
            source,
            amount_base,
            last_request_id: 0,
        }
    }

    pub fn has_source(&self) -> bool {
        self.source.is_some()
    }

    pub fn last_request_id(&self) -> u64 {
        self.last_request_id
    }

    /// Test hook: pretend `id` was the last request id used.
    #[cfg(test)]
    pub(crate) fn set_last_request_id(&mut self, id: u64) {
        self.last_request_id = id;
    }

    pub fn on_tx_commit(
        &mut self,
        host: &Host,
        stats: &Stats,
        mirror: &Mirror,
        view: &TxCommitView<'_>,
        now: u64,
    ) {
        if !self.enabled {
            return;
        }
        let fixed = &view.fixed;
        match fixed.origin() {
            Some(Origin::LeaderBanking | Origin::LeaderBundle) => {}
            Some(Origin::MevInject) => {
                stats.echo_skipped_origin.inc();
                return;
            }
            Some(Origin::ReplayOrOther) | None => return,
        }
        let matched: Vec<Pubkey> = view
            .writes()
            .filter(|write| mirror.matches(&write.fixed.pubkey, &write.fixed.owner))
            .map(|write| write.fixed.pubkey)
            .collect();
        if matched.is_empty() {
            return;
        }
        stats.echo_triggers.inc();
        let Some(source) = self.source.as_mut() else {
            stats.echo_skipped_no_source.inc();
            return;
        };
        let Some(fee_payer) = view.body().and_then(|body| body.keys().get(0).copied()) else {
            stats.echo_skipped_no_body.inc();
            return;
        };
        if fee_payer == source.fee_payer() {
            stats.echo_skipped_self.inc();
            return;
        }
        let bank = fixed.prefix.bank_id;
        if mirror.tree().state(bank) != BankState::Live {
            stats.echo_skipped_bank.inc();
            return;
        }
        if !mirror.trusted_at(&matched, bank) {
            stats.echo_skipped_untrusted.inc();
            return;
        }
        let Some(request_id) = self.last_request_id.checked_add(1) else {
            // Every id is used; reusing one would be refused anyway.
            stats.echo_ids_exhausted.inc();
            return;
        };
        self.last_request_id = request_id;
        let Some(amount) = self.amount_base.checked_add(request_id) else {
            stats.echo_skipped_amount.inc();
            return;
        };
        let trigger = Trigger {
            slot: fixed.prefix.slot,
            bank_id: bank,
            commit_seq: fixed.prefix.commit_seq,
            signature: fixed.signature,
            fee_payer,
            request_id,
            amount,
        };
        let Some(tx) = source
            .transfer(&trigger)
            .filter(|tx| !tx.is_empty() && tx.len() <= usize::from(MAX_INJECT_TX_BYTES))
        else {
            stats.echo_refused.inc();
            return;
        };
        let request = InjectRequest {
            request_id,
            target_slot: trigger.slot,
            target_bank_id: bank,
            trigger_commit_seq: trigger.commit_seq,
            submit_ns: now,
            trigger_signature: trigger.signature,
            req_flags: REQ_REQUIRE_TRIGGER,
            // `generation` and `num_txs` are filled in by `Host::inject`.
            ..InjectRequest::ZERO
        };
        match host.inject(&request, &[&tx]) {
            Ok(()) => stats.echo_injected.inc(),
            Err(_) => stats.echo_refused.inc(),
        }
    }

    /// Attributes an `INJECT_RESULT`: ours if it carries this session's
    /// generation and an id this module used.
    pub fn on_result(&self, host: &Host, stats: &Stats, result: &InjectResult) {
        let ours = result.generation == host.generation()
            && (1..=self.last_request_id).contains(&result.request_id);
        if !ours {
            stats.results_foreign.inc();
            return;
        }
        stats.results_ours.inc();
        if result.status() == Some(RequestStatus::Executed) {
            stats.results_ours_executed.inc();
        }
    }
}
