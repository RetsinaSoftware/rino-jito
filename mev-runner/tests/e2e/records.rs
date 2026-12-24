//! Valid feed records of every producer kind, built with the WP1 typed
//! encoders and padded to the ring framing (a multiple of 16). Every
//! `publish_ns` is the current `CLOCK_MONOTONIC`, the runner's clock too.

use mev_api::{
    abi::monotonic_ns,
    wire::{
        AccountWrite, BANK_FROZEN, BankEntry, BankEvent, BankEventKind, BankStatus, BanksReply,
        BanksReplyEncoder, DeshredTx, FeedPrefix, InjectResult, Origin, QueryReply,
        QueryReplyEncoder, REPLY_FROZEN, RequestStatus, SubscriptionActive, TxBody, TxCommit,
        TxCommitEncoder, encode_account_write, encode_deshred_tx,
    },
};

pub type Pubkey = [u8; 32];

/// The bank every record is about.
pub const BANK: (u64, u64) = (11, 101);
pub const PARENT: (u64, u64) = (10, 100);
pub const OWNER: Pubkey = [0x0E; 32];
pub const ACCOUNT: Pubkey = [0xA1; 32];
pub const PAYER: Pubkey = [0x50; 32];

fn encoded(fill: impl FnOnce(&mut [u8]) -> usize) -> Vec<u8> {
    let mut buf = vec![0u8; 8 * 1024];
    let len = fill(&mut buf);
    buf.truncate(len.next_multiple_of(16));
    buf
}

pub fn prefix(bank: (u64, u64), commit_seq: u64) -> FeedPrefix {
    FeedPrefix {
        publish_ns: monotonic_ns(),
        slot: bank.0,
        bank_id: bank.1,
        commit_seq,
    }
}

fn account(key: Pubkey, lamports: u64) -> AccountWrite {
    AccountWrite {
        pubkey: key,
        owner: OWNER,
        lamports,
        data_len: 8,
        ..AccountWrite::ZERO
    }
}

pub fn bank_status() -> Vec<u8> {
    let record = BankStatus {
        prefix: prefix(BANK, 0),
        parent_slot: PARENT.0,
        ..BankStatus::ZERO
    };
    encoded(|buf| record.encode(buf).unwrap())
}

pub fn inject_result(request_id: u64, generation: u64) -> Vec<u8> {
    let record = InjectResult {
        prefix: prefix(BANK, 0),
        request_id,
        generation,
        request_status: RequestStatus::NotLeader.to_wire(),
        num_txs: 1,
        ..InjectResult::ZERO
    };
    encoded(|buf| record.encode(buf).unwrap())
}

pub fn account_write(commit_seq: u64) -> Vec<u8> {
    let prefix = prefix(BANK, commit_seq);
    encoded(|buf| encode_account_write(buf, &prefix, &account(ACCOUNT, 3), &[4; 8]).unwrap())
}

/// A standalone store of [`ACCOUNT`] with `data_len` complete data bytes.
pub fn account_write_sized(commit_seq: u64, data_len: usize) -> Vec<u8> {
    let prefix = prefix(BANK, commit_seq);
    let account = AccountWrite {
        data_len: data_len as u32,
        ..account(ACCOUNT, 3)
    };
    encoded(|buf| encode_account_write(buf, &prefix, &account, &vec![4; data_len]).unwrap())
}

/// [`tx_commit`] whose write of [`ACCOUNT`] carries `data_len` complete
/// data bytes.
pub fn tx_commit_sized(commit_seq: u64, data_len: usize) -> Vec<u8> {
    let fixed = TxCommit {
        prefix: prefix(BANK, commit_seq),
        signature: signature(commit_seq),
        tx_flags: Origin::LeaderBanking.to_wire(),
        ..TxCommit::ZERO
    };
    let write = AccountWrite {
        data_len: data_len as u32,
        ..account(ACCOUNT, 7)
    };
    encoded(|buf| {
        let mut encoder = TxCommitEncoder::new(buf, &fixed).unwrap();
        encoder
            .body(&body(2), |body| {
                body.key(&PAYER, true)?;
                body.key(&ACCOUNT, true)
            })
            .unwrap();
        encoder.write(&write, &vec![2; data_len]).unwrap();
        encoder.finish().unwrap()
    })
}

pub fn bank_created() -> Vec<u8> {
    bank_event(BankEventKind::Created, BANK, PARENT)
}

/// A `BANK_EVENT` of `kind` about `bank` (`(slot, bank_id)`).
pub fn bank_event(kind: BankEventKind, bank: (u64, u64), parent: (u64, u64)) -> Vec<u8> {
    let record = BankEvent {
        prefix: prefix(bank, 0),
        event: kind.to_wire(),
        parent_slot: parent.0,
        parent_bank_id: parent.1,
        ..BankEvent::ZERO
    };
    encoded(|buf| record.encode(buf).unwrap())
}

pub fn subscription_active(sub_version: u64) -> Vec<u8> {
    let record = SubscriptionActive {
        prefix: prefix((0, 0), 0),
        sub_version,
    };
    encoded(|buf| record.encode(buf).unwrap())
}

fn body(keys: usize) -> TxBody {
    TxBody {
        num_signers: 1,
        num_static_keys: keys as u16,
        ..TxBody::ZERO
    }
}

fn signature(marker: u64) -> [u8; 64] {
    let mut signature = [0x5A; 64];
    signature[..8].copy_from_slice(&marker.to_le_bytes());
    signature
}

/// A leader commit of a transaction paid by [`PAYER`] that wrote
/// [`ACCOUNT`].
pub fn tx_commit(commit_seq: u64) -> Vec<u8> {
    let fixed = TxCommit {
        prefix: prefix(BANK, commit_seq),
        signature: signature(commit_seq),
        tx_flags: Origin::LeaderBanking.to_wire(),
        ..TxCommit::ZERO
    };
    encoded(|buf| {
        let mut encoder = TxCommitEncoder::new(buf, &fixed).unwrap();
        encoder
            .body(&body(2), |body| {
                body.key(&PAYER, true)?;
                body.key(&ACCOUNT, true)
            })
            .unwrap();
        encoder.write(&account(ACCOUNT, 7), &[2; 8]).unwrap();
        encoder.finish().unwrap()
    })
}

pub fn deshred_tx(marker: u64) -> Vec<u8> {
    let fixed = DeshredTx {
        prefix: prefix(BANK, 0),
        shred_start: 0,
        shred_end_exclusive: 1,
        signature: signature(marker),
        ..DeshredTx::ZERO
    };
    encoded(|buf| {
        encode_deshred_tx(buf, &fixed, &body(2), |body| {
            body.key(&PAYER, true)?;
            body.key(&ACCOUNT, true)
        })
        .unwrap()
    })
}

/// A frozen reply with [`ACCOUNT`]. Its id was never asked for by this
/// runner (its query slot answers -3).
pub fn query_reply(query_id: u64) -> Vec<u8> {
    let fixed = QueryReply {
        prefix: prefix(BANK, 1),
        query_id,
        reply_flags: REPLY_FROZEN,
        ..QueryReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = QueryReplyEncoder::new(buf, &fixed).unwrap();
        encoder.account(&account(ACCOUNT, 5), &[1; 8]).unwrap();
        encoder.finish().unwrap()
    })
}

pub fn banks_reply(query_id: u64) -> Vec<u8> {
    let fixed = BanksReply {
        prefix: prefix((0, 0), 0),
        query_id,
        root_slot: PARENT.0,
        root_bank_id: PARENT.1,
        ..BanksReply::ZERO
    };
    encoded(|buf| {
        let mut encoder = BanksReplyEncoder::new(buf, &fixed).unwrap();
        encoder
            .bank(&BankEntry {
                slot: PARENT.0,
                bank_id: PARENT.1,
                parent_slot: PARENT.0 - 1,
                parent_bank_id: PARENT.1 - 1,
                bank_flags: BANK_FROZEN,
                ..BankEntry::ZERO
            })
            .unwrap();
        encoder.finish().unwrap()
    })
}
