//! Makes a start file from a recording: what the recorder read with
//! `GetAccounts`, brought forward by the recorded writes to one root.

use {
    crate::{
        files::Files,
        model::{BankKey, Found, Model, Watch},
        order::{Item, OrderError, Ordered, What},
        scan::Scan,
    },
    mev_api::wire::{FeedItem, FeedRecord, SubscribeView, WireError},
    mev_feed_file::{
        Mark,
        read::{ReadError, Reader},
        start::{
            ACCOUNT_EXECUTABLE, ACCOUNT_STALE, Account, Bank, Missing, SOURCE_RECORDING, Writer,
        },
    },
    std::{collections::BTreeSet, io, path::Path},
};

#[derive(Debug)]
pub enum MakeError {
    Read(ReadError),
    Order(OrderError),
    Subscription(WireError),
    Write(io::Error),
    /// The recording has no slot to start from.
    NoStart(String),
}

impl core::fmt::Display for MakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read(error) => write!(f, "{error}"),
            Self::Order(error) => write!(f, "{error}"),
            Self::Subscription(error) => write!(f, "the recorded subscription: {error:?}"),
            Self::Write(error) => write!(f, "the start file: {error}"),
            Self::NoStart(what) => write!(f, "{what}"),
        }
    }
}

/// What the start file holds.
#[derive(Debug, PartialEq, Eq)]
pub struct Made {
    pub bank: BankKey,
    pub accounts: u64,
    pub missing: u64,
    /// Accounts and keys without one that are what they were when last
    /// heard of, because later writes are not recorded.
    pub stale: u64,
    /// Keys the recorder asked for or saw of which the account cannot be
    /// told.
    pub unknown: BTreeSet<[u8; 32]>,
}

/// Writes the start file `out` of the recording's first root at or above
/// `from_slot` from which a replay can begin.
pub fn from_recording(
    dir: &Path,
    recording: u64,
    from_slot: u64,
    out: &Path,
) -> Result<Made, MakeError> {
    let reader = Reader::open(dir, recording).map_err(MakeError::Read)?;
    let header = reader.header().clone();
    let subscription =
        SubscribeView::parse(&header.subscription).map_err(MakeError::Subscription)?;
    let watch = Watch::new(&subscription);
    let scan = Scan::of(dir, recording).map_err(MakeError::Order)?;
    let mut model = Model::new(watch);
    model.expect(&scan.losses);
    let mut learner = Learner::new(model);
    let mut ordered = Ordered::new(reader);
    let mut marks = 0u64;
    while let Some(item) = ordered.next_item().map_err(MakeError::Order)? {
        marks = marks.saturating_add(u64::from(matches!(item.what, What::Mark(_))));
        learner.take(&item);
        if let Some(root) = learner.ready(from_slot) {
            let bank = Bank {
                slot: root.0,
                bank_id: root.1,
                source: SOURCE_RECORDING,
            };
            let writer = Writer::create(out, &header, &bank).map_err(MakeError::Write)?;
            let files = Files::new(dir, recording);
            return write(&learner.model, root, &files, writer).map_err(MakeError::Write);
        }
    }
    Err(MakeError::NoStart(if marks == 0 {
        "the recorder did not get to read all keys of its list, so there is no slot to start from"
            .to_string()
    } else {
        format!("no root at or above slot {from_slot} with every account known")
    }))
}

fn write(model: &Model, root: BankKey, files: &Files, mut writer: Writer) -> io::Result<Made> {
    let mut made = Made {
        bank: root,
        accounts: 0,
        missing: 0,
        stale: 0,
        unknown: BTreeSet::new(),
    };
    let mut data = Vec::new();
    for (key, answer) in model.known() {
        let as_of = answer.stale.unwrap_or(root.0);
        // The last write can be in the root itself, and one behind it there
        // not recorded: the slot alone would not say that.
        let stale = if answer.stale.is_some() {
            made.stale = made.stale.saturating_add(1);
            ACCOUNT_STALE
        } else {
            0
        };
        match answer.found {
            Found::Unknown => {
                made.unknown.insert(key);
            }
            Found::Missing => writer.missing(&Missing {
                key,
                as_of,
                flags: stale,
            })?,
            Found::Account(version) => {
                files.read(&version.data, &mut data)?;
                let account = Account {
                    key,
                    owner: version.owner,
                    lamports: version.lamports,
                    as_of,
                    data_len: 0,
                    at: 0,
                    flags: if version.executable {
                        stale | ACCOUNT_EXECUTABLE
                    } else {
                        stale
                    },
                };
                writer.account(&account, &data)?;
            }
        }
    }
    let totals = writer.finish()?;
    made.accounts = totals.accounts;
    made.missing = totals.missing;
    Ok(made)
}

/// Follows a recording from its first record.
pub(crate) struct Learner {
    model: Model,
    /// The recorder's word that every key is read, unless something was
    /// lost since.
    mark: Option<Mark>,
}

impl Learner {
    pub(crate) fn new(model: Model) -> Self {
        Self { model, mark: None }
    }

    #[cfg(test)]
    pub(crate) fn model(&self) -> &Model {
        &self.model
    }

    pub(crate) fn take(&mut self, item: &Item) {
        self.model.pass(item.due);
        match &item.what {
            What::Mark(mark) => self.mark = Some(*mark),
            // Which banks there are is not known any more.
            What::Lost { .. } if item.ring == mev_api::layout::RING_EVENTS => self.forget(),
            What::Lost { since, kind, .. } if crate::is_account_ring(item.ring, *kind) => {
                self.model.damage(*since);
                self.mark = None;
            }
            What::Lost { .. } => {}
            What::LostOutsideRings { .. } => self.forget(),
            What::Record {
                kind,
                payload,
                location,
            } => {
                if let Ok(FeedItem::Known { record, .. }) = FeedRecord::parse(*kind, payload) {
                    let place = crate::files::place(payload, *location);
                    self.record(&record, place);
                }
            }
        }
    }

    fn forget(&mut self) {
        self.model.forget();
        self.mark = None;
    }

    fn record(&mut self, record: &FeedRecord<'_>, place: impl Fn(&[u8]) -> crate::model::Data) {
        match record {
            // Writes before this were not selected.
            FeedRecord::SubscriptionActive(_) => self.model.damage(0),
            FeedRecord::BankEvent(event) => self.model.event(event),
            FeedRecord::BanksReply(reply) if !reply.fixed.aborted() => {
                for bank in reply.banks() {
                    self.model.listed(
                        (bank.slot, bank.bank_id),
                        (bank.parent_slot, bank.parent_bank_id),
                        bank.frozen(),
                    );
                }
                self.model
                    .first_root((reply.fixed.root_slot, reply.fixed.root_bank_id));
            }
            FeedRecord::TxCommit(view) => self.model.commit(view, place),
            FeedRecord::AccountWrite(record) => {
                let bank = (record.prefix.slot, record.prefix.bank_id);
                self.model
                    .standalone(bank, record.prefix.commit_seq, &record.write, place);
            }
            FeedRecord::QueryReply(view) => self.model.reply(view, place),
            _ => {}
        }
    }

    /// The root, if a replay can begin above it.
    fn ready(&self, from_slot: u64) -> Option<BankKey> {
        let mark = self.mark?;
        let root = self.model.root()?;
        (root.0 >= from_slot.max(mark.from_slot)).then_some(root)
    }
}
