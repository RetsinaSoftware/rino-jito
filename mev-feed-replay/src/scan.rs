//! One pass over a recording before anything is played: what the replay's
//! rings must look like, which banks there were, and whether a start file
//! joins it without a gap.

use {
    crate::{
        is_account_ring,
        model::BankKey,
        order::{OrderError, Ordered, What},
    },
    mev_api::{
        layout::FIRST_POOL_RING,
        wire::{
            BankEventKind, FeedItem, FeedRecord, KIND_BANK_EVENT, KIND_BANKS_REPLY,
            KIND_DESHRED_TX, KIND_DESHRED_WIRE_TX, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT,
        },
    },
    mev_feed_file::{
        Header,
        read::{Reader, Tail},
        start,
    },
    std::{
        collections::{BTreeSet, HashMap},
        path::Path,
    },
};

#[derive(Debug)]
pub struct Scan {
    pub header: Header,
    /// The highest pool ring with a record.
    pub pool_top: u32,
    /// The longest payload of a record that is played.
    pub max_payload: usize,
    /// Parent of every bank made while the subscription was active. Every
    /// write to one of these was seen.
    pub created: HashMap<BankKey, BankKey>,
    /// Parent of every bank that was there before.
    pub before: HashMap<BankKey, BankKey>,
    /// In the order of the recording.
    pub rooted: Vec<BankKey>,
    /// Losses of records that can have been writes: the time of the last
    /// record before each and of the first one after it, in order.
    pub losses: Vec<(u64, u64)>,
    pub tail: Option<Tail>,
}

impl Scan {
    pub fn of(dir: &Path, recording: u64) -> Result<Self, OrderError> {
        let reader = Reader::open(dir, recording).map_err(OrderError::Read)?;
        let mut ordered = Ordered::new(reader);
        let mut scan = Self {
            header: ordered.header().clone(),
            pool_top: FIRST_POOL_RING,
            max_payload: 0,
            created: HashMap::new(),
            before: HashMap::new(),
            rooted: Vec::new(),
            losses: Vec::new(),
            tail: None,
        };
        let mut active = false;
        while let Some(item) = ordered.next_item()? {
            let (kind, payload) = match &item.what {
                What::Record { kind, payload, .. } => (*kind, payload),
                What::Lost { kind, since, .. } if is_account_ring(item.ring, *kind) => {
                    scan.losses.push((*since, item.due));
                    continue;
                }
                _ => continue,
            };
            match kind {
                KIND_TX_COMMIT | KIND_DESHRED_TX | KIND_DESHRED_WIRE_TX => {
                    scan.pool_top = scan.pool_top.max(item.ring);
                }
                KIND_SUBSCRIPTION_ACTIVE => active = true,
                KIND_BANK_EVENT | KIND_BANKS_REPLY => {
                    if let Ok(FeedItem::Known { record, .. }) = FeedRecord::parse(kind, payload) {
                        scan.topology(&record, active);
                    }
                    continue;
                }
                _ => {}
            }
            scan.max_payload = scan.max_payload.max(payload.len());
        }
        scan.losses.sort_unstable();
        scan.tail = ordered.tail();
        // A bank is made once, and can be listed before its event is read.
        let created = &scan.created;
        scan.before.retain(|bank, _| !created.contains_key(bank));
        Ok(scan)
    }

    fn topology(&mut self, record: &FeedRecord<'_>, active: bool) {
        match record {
            FeedRecord::BankEvent(event) => {
                let bank = (event.prefix.slot, event.prefix.bank_id);
                let parent = (event.parent_slot, event.parent_bank_id);
                match event.kind() {
                    Some(BankEventKind::Created) if active => {
                        self.created.insert(bank, parent);
                    }
                    Some(BankEventKind::Created) => {
                        self.before.insert(bank, parent);
                    }
                    Some(BankEventKind::Rooted) => self.rooted.push(bank),
                    _ => {}
                }
            }
            FeedRecord::BanksReply(reply) if !reply.fixed.aborted() => {
                let root = (reply.fixed.root_slot, reply.fixed.root_bank_id);
                if self.rooted.is_empty() {
                    self.rooted.push(root);
                }
                for bank in reply.banks() {
                    self.before
                        .entry((bank.slot, bank.bank_id))
                        .or_insert((bank.parent_slot, bank.parent_bank_id));
                }
            }
            _ => {}
        }
    }

    /// The bank of the start file as the recording knows it. An error says
    /// why a replay cannot begin there.
    pub fn join(&self, start: &start::Bank) -> Result<BankKey, String> {
        let root = self
            .rooted
            .iter()
            .find(|(slot, id)| {
                *slot == start.slot && (start.bank_id == start::NO_BANK_ID || *id == start.bank_id)
            })
            .copied()
            .ok_or_else(|| match (self.rooted.first(), self.rooted.last()) {
                (Some(first), Some(last)) => format!(
                    "slot {} of the start file is not a root of this recording, whose roots go \
                     from {} to {}",
                    start.slot, first.0, last.0
                ),
                _ => "the recording has no root".to_string(),
            })?;
        let mut above = BTreeSet::new();
        for bank in self.before.keys() {
            if bank.0 > root.0 && self.descends(*bank, root) {
                above.insert(bank.0);
            }
        }
        if let (Some(first), Some(last)) = (above.first(), above.last()) {
            return Err(format!(
                "the start file is of slot {}, but slots {first} to {last} above it were there \
                 before the recording and can lack writes: a start file of slot {last} or later \
                 is needed",
                root.0
            ));
        }
        if !self.created.values().any(|parent| *parent == root) {
            return Err(format!(
                "no bank on top of slot {} of the start file was recorded",
                root.0
            ));
        }
        Ok(root)
    }

    fn descends(&self, bank: BankKey, of: BankKey) -> bool {
        let mut at = bank;
        while at != of {
            let parent = self.created.get(&at).or_else(|| self.before.get(&at));
            match parent {
                Some(parent) if parent.0 < at.0 => at = *parent,
                _ => return false,
            }
        }
        true
    }
}
