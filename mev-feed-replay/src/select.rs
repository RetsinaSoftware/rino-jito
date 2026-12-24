//! The module's subscription against the recorded one.
//!
//! The same subscription gets the records as they are. A narrower one gets
//! what the validator would have selected and copied for it, made from the
//! recorded records. A wider one cannot be served.

use {
    mev_api::wire::{
        ACCT_DATA_OMITTED, ACCT_DATA_TRUNCATED, AccountWrite, AccountWriteRecord, AccountWriteView,
        FeedItem, FeedRecord, SubscribeView, TX_WRITES_TRUNCATED, TxCommitEncoder, TxCommitView,
        WireError, encode_account_write,
    },
    mev_host::Filter,
    std::collections::HashSet,
};

/// What the recording was subscribed to.
#[derive(Clone, Debug)]
pub struct Recorded {
    owners: HashSet<[u8; 32]>,
    accounts: HashSet<[u8; 32]>,
    full_write_set: bool,
    want_deshred: bool,
    deshred_all: bool,
    max_account_bytes: u32,
}

/// What becomes of a record.
#[derive(Debug, PartialEq, Eq)]
pub enum Chosen {
    AsRecorded,
    /// The validator would not have published it.
    Skip,
    /// This body instead.
    Instead(Vec<u8>),
}

impl Recorded {
    pub fn new(subscription: &SubscribeView<'_>) -> Self {
        Self {
            owners: subscription.owner_programs.iter().copied().collect(),
            accounts: subscription.accounts.iter().copied().collect(),
            full_write_set: subscription.header.full_write_set(),
            want_deshred: subscription.header.want_deshred(),
            deshred_all: subscription.header.deshred_all(),
            max_account_bytes: subscription.header.max_account_bytes,
        }
    }

    /// Whether `filter` is the recorded subscription; an error if it asks
    /// for something that was not recorded.
    pub fn same_as(&self, filter: &Filter) -> Result<bool, String> {
        let owners = count(&self.owners, |key| filter.is_owner_program(key));
        let accounts = count(&self.accounts, |key| filter.is_account(key));
        let (asked_owners, asked_accounts) = filter.len();
        let mut wider = Vec::new();
        if asked_owners > owners {
            wider.push(format!(
                "{} owner programs",
                asked_owners.saturating_sub(owners)
            ));
        }
        if asked_accounts > accounts {
            wider.push(format!(
                "{} accounts",
                asked_accounts.saturating_sub(accounts)
            ));
        }
        if filter.full_write_set() && !self.full_write_set {
            wider.push("FULL_WRITE_SET".to_string());
        }
        if filter.want_deshred() && !self.want_deshred {
            wider.push("WANT_DESHRED".to_string());
        }
        if filter.deshred_all() && !self.deshred_all {
            wider.push("DESHRED_ALL".to_string());
        }
        if !wider.is_empty() {
            return Err(format!(
                "the module subscribes to what was not recorded: {}",
                wider.join(", ")
            ));
        }
        Ok(owners == self.owners.len()
            && accounts == self.accounts.len()
            && filter.full_write_set() == self.full_write_set
            && filter.want_deshred() == self.want_deshred
            && filter.deshred_all() == self.deshred_all
            && filter.max_account_bytes() >= self.max_account_bytes.min(MOST_COPIED))
    }

    fn matches(&self, key: &[u8; 32]) -> bool {
        self.owners.contains(key) || self.accounts.contains(key)
    }
}

/// Most bytes of one account that any validator copies.
const MOST_COPIED: u32 = mev_api::layout::MAX_ACCOUNT_BYTES_CAP;

fn count(keys: &HashSet<[u8; 32]>, asked: impl Fn(&[u8; 32]) -> bool) -> usize {
    keys.iter().filter(|key| asked(key)).count()
}

/// What `filter`, which is narrower than `recorded`, gets of a record.
pub fn choose(
    recorded: &Recorded,
    filter: &Filter,
    kind: u16,
    payload: &[u8],
) -> Result<Chosen, WireError> {
    let FeedItem::Known { record, .. } = FeedRecord::parse(kind, payload)? else {
        return Ok(Chosen::AsRecorded);
    };
    match record {
        FeedRecord::TxCommit(view) => choose_commit(recorded, filter, &view, payload.len()),
        FeedRecord::AccountWrite(record) => {
            choose_standalone(recorded, filter, &record, payload.len())
        }
        FeedRecord::DeshredTx(_) | FeedRecord::DeshredWireTx(_) if !filter.want_deshred() => {
            Ok(Chosen::Skip)
        }
        _ => Ok(Chosen::AsRecorded),
    }
}

/// A record is selected by a key of its message, by a stored account or by
/// the owner a stored account has or had. The last is not in the record: if
/// nothing in it matches the recorded subscription either, it was that, and
/// the record is given rather than held back.
fn choose_commit(
    recorded: &Recorded,
    filter: &Filter,
    view: &TxCommitView<'_>,
    room: usize,
) -> Result<Chosen, WireError> {
    let by = |key: &dyn Fn(&[u8; 32]) -> bool, owner: &dyn Fn(&[u8; 32]) -> bool| {
        view.body().is_some_and(|body| body.keys().iter().any(key))
            || view
                .writes()
                .any(|write| key(&write.fixed.pubkey) || owner(&write.fixed.owner))
    };
    let asked = by(&|key| filter.matches_key(key), &|owner| {
        filter.is_owner_program(owner)
    });
    if !asked
        && by(&|key| recorded.matches(key), &|owner| {
            recorded.owners.contains(owner)
        })
    {
        return Ok(Chosen::Skip);
    }
    let mut out = vec![0u8; room];
    let mut encoder = TxCommitEncoder::new(&mut out, &view.fixed)?;
    if view.fixed.tx_flags & TX_WRITES_TRUNCATED != 0 {
        encoder.mark_writes_truncated();
    }
    if let Some(body) = view.body() {
        encoder.body(&body.fixed, |out| {
            for (index, key) in body.keys().iter().enumerate() {
                out.key(key, body.is_writable(index) == Some(true))?;
            }
            for key in body.lookup_table_keys().iter() {
                out.lookup_table_key(key)?;
            }
            for ix in body.instructions() {
                out.instruction(ix.program_index, ix.accounts.iter(), ix.data)?;
            }
            Ok(())
        })?;
    }
    for write in view.writes() {
        let (fixed, data) = reshaped(filter, &write);
        encoder.write(&fixed, data)?;
    }
    for section in view.ext_sections() {
        encoder.ext_section(section.section_kind, section.data)?;
    }
    let len = encoder.finish()?;
    out.truncate(len);
    Ok(Chosen::Instead(out))
}

fn choose_standalone(
    recorded: &Recorded,
    filter: &Filter,
    record: &AccountWriteRecord<'_>,
    room: usize,
) -> Result<Chosen, WireError> {
    let (key, owner) = (&record.write.fixed.pubkey, &record.write.fixed.owner);
    if !filter.matches_account(key, owner)
        && (recorded.matches(key) || recorded.owners.contains(owner))
    {
        return Ok(Chosen::Skip);
    }
    let (fixed, data) = reshaped(filter, &record.write);
    let mut out = vec![0u8; room];
    let len = encode_account_write(&mut out, &record.prefix, &fixed, data)?;
    out.truncate(len);
    Ok(Chosen::Instead(out))
}

/// The account with as much data as `filter` asks for, flagged as the
/// validator does it.
fn reshaped<'a>(filter: &Filter, write: &AccountWriteView<'a>) -> (AccountWrite, &'a [u8]) {
    let mut fixed = write.fixed;
    if fixed.data_omitted() {
        return (fixed, &[]);
    }
    if !filter.wants_data(&fixed.pubkey, &fixed.owner) {
        fixed.acct_flags &= !ACCT_DATA_TRUNCATED;
        fixed.acct_flags |= ACCT_DATA_OMITTED;
        return (fixed, &[]);
    }
    let limit = usize::try_from(filter.max_account_bytes()).unwrap_or(usize::MAX);
    let data = write.data().get(..limit).unwrap_or(write.data());
    if data.len() < write.data().len() {
        fixed.acct_flags |= ACCT_DATA_TRUNCATED;
    }
    (fixed, data)
}
