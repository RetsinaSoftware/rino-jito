//! The subscription filter (design 5.5): two immutable sets of 32-byte keys,
//! built on `mevSession` and swapped atomically.
//!
//! Each set is an open-addressed table keyed by a hash of the full key with a
//! per-build random seed. A lookup probes at most [`MAX_PROBES`] slots, so its
//! cost is bounded whatever the peer subscribed to; a key that cannot be
//! placed within that limit makes the build retry with a new seed and then
//! with a larger table, a bounded number of times. Keys chosen to defeat the
//! hash can therefore only fail the peer's own subscription.
//!
//! # The membership union (design 26.5)
//!
//! A subscription whose owner and account sets are both
//! non-empty also gets an optional third table: the union of the two, each
//! key stored once with two membership bits (owner program, account) in the
//! low bits of its tag. It is built after, and from the same Subscribe body
//! as, the two sets above, which stay authoritative: they alone decide
//! whether a subscription is accepted, and every answer of the existing
//! methods still comes from them. The union is an accelerator for one
//! question only, whether a message key is a member of either set
//! ([`Filter::matches_message_key`]: one probe sequence instead of two).
//!
//! Its build is bounded more tightly than the sets' (one doubling, and a
//! byte cap, [`UNION_MAX_BYTES`]) and can only leave it absent: whatever the
//! reason (a set empty, the cap, the allocation, the probe limit), the
//! filter is built as before and the question is answered by the two sets.
//! Built once on the control thread; never changed afterwards. Memory: the
//! table's slots, plus one fallibly allocated out-of-line element of 72
//! bytes (its hasher seeds, mask, slot `Vec` header and length); the filter
//! itself grows by a `Vec` header and a reason byte.

use {
    ahash::RandomState,
    mev_api::wire::{Keys, SUB_DESHRED_ALL, SUB_FULL_WRITE_SET, SUB_WANT_DESHRED, SubscribeView},
};

/// Slots a lookup or an insertion examines at most.
pub const MAX_PROBES: usize = 8;
/// Seeds tried per table size.
const SEEDS_PER_SIZE: usize = 8;
/// Times the table is doubled beyond load 0.5 before the build gives up.
const MAX_DOUBLINGS: usize = 4;
const MIN_SLOTS: usize = 16;
/// Set in every stored tag, so 0 means "empty".
const TAG_BIT: u64 = 1 << 63;

/// Why a subscription could not be turned into a filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterError {
    /// The table could not be allocated.
    Alloc,
    /// No seed and size within the bounds placed every key in
    /// [`MAX_PROBES`] probes.
    ProbeLimit,
}

#[derive(Clone, Copy)]
struct Slot {
    tag: u64,
    key: [u8; 32],
}

const EMPTY: Slot = Slot {
    tag: 0,
    key: [0; 32],
};

/// Probe `index` of the sequence for `hash`: double hashing with an odd
/// step, which visits distinct slots in a power-of-two table.
fn position(hash: u64, index: usize, mask: usize) -> usize {
    let start = usize::try_from(hash & 0xFFFF_FFFF).unwrap_or(0);
    let step = usize::try_from(hash >> 32).unwrap_or(0) | 1;
    start.wrapping_add(step.wrapping_mul(index)) & mask
}

struct KeySet {
    hasher: RandomState,
    mask: usize,
    slots: Vec<Slot>,
    len: usize,
}

impl KeySet {
    fn empty() -> Self {
        Self {
            hasher: RandomState::new(),
            mask: 0,
            slots: Vec::new(),
            len: 0,
        }
    }

    fn build(keys: Keys<'_>) -> Result<Self, FilterError> {
        let count = keys.len();
        if count == 0 {
            return Ok(Self::empty());
        }
        let mut slots_len = count
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .ok_or(FilterError::Alloc)?
            .max(MIN_SLOTS);
        for _ in 0..=MAX_DOUBLINGS {
            for _ in 0..SEEDS_PER_SIZE {
                if let Some(set) = Self::try_build(keys.iter(), slots_len)? {
                    return Ok(set);
                }
            }
            slots_len = slots_len.checked_mul(2).ok_or(FilterError::Alloc)?;
        }
        Err(FilterError::ProbeLimit)
    }

    /// `Ok(None)` when a key did not fit within the probe limit.
    fn try_build<'a, I>(keys: I, slots_len: usize) -> Result<Option<Self>, FilterError>
    where
        I: Iterator<Item = &'a [u8; 32]>,
    {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(slots_len)
            .map_err(|_| FilterError::Alloc)?;
        slots.resize(slots_len, EMPTY);
        let mut set = Self {
            hasher: RandomState::new(),
            mask: slots_len.wrapping_sub(1),
            slots,
            len: 0,
        };
        for key in keys {
            if !set.insert(key) {
                return Ok(None);
            }
        }
        Ok(Some(set))
    }

    /// Places `key` unless it is already present. `false` if neither
    /// happened within the probe limit.
    fn insert(&mut self, key: &[u8; 32]) -> bool {
        let hash = self.hasher.hash_one(key);
        let tag = hash | TAG_BIT;
        for index in 0..MAX_PROBES {
            let Some(slot) = self.slots.get_mut(position(hash, index, self.mask)) else {
                return false;
            };
            if slot.tag == 0 {
                *slot = Slot { tag, key: *key };
                self.len = self.len.saturating_add(1);
                return true;
            }
            if slot.tag == tag && slot.key == *key {
                return true;
            }
        }
        false
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        if self.len == 0 {
            return false;
        }
        let hash = self.hasher.hash_one(key);
        let tag = hash | TAG_BIT;
        for index in 0..MAX_PROBES {
            let Some(slot) = self.slots.get(position(hash, index, self.mask)) else {
                return false;
            };
            if slot.tag == 0 {
                return false;
            }
            if slot.tag == tag && slot.key == *key {
                return true;
            }
        }
        false
    }
}

/// Membership bits of a union slot, in the low bits of its tag.
const MEMBER_MASK: u64 = 0b11;
const MEMBER_OWNER: u64 = 0b01;
const MEMBER_ACCOUNT: u64 = 0b10;

/// Most bytes of slots a membership union may take. The largest admitted
/// subscription (256 owner programs, 65 536 accounts) needs 262 144 slots
/// of 40 bytes (10 MiB) at load 0.5, and one doubling 20 MiB.
pub const UNION_MAX_BYTES: usize = 32 << 20;

/// Times a union's table is doubled beyond load 0.5 before it is given up.
const UNION_MAX_DOUBLINGS: usize = 1;

/// Why a filter has no membership union.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnionAbsent {
    /// Not subscribed, or a set is empty: one set already answers in one
    /// probe sequence (an empty set answers without probing).
    NotNeeded,
    /// The table would exceed [`UNION_MAX_BYTES`].
    TooLarge,
    /// The table could not be allocated.
    Alloc,
    /// No seed and size within the bounds placed every key.
    ProbeLimit,
}

impl UnionAbsent {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotNeeded => "not-needed",
            Self::TooLarge => "too-large",
            Self::Alloc => "alloc",
            Self::ProbeLimit => "probe-limit",
        }
    }
}

/// The bounds of a union build.
#[derive(Clone, Copy, Debug)]
struct UnionBounds {
    /// The first table size; `None`: twice the key count, rounded up to a
    /// power of two, at least [`MIN_SLOTS`].
    first_slots: Option<usize>,
    max_doublings: usize,
    max_bytes: usize,
}

const UNION_BOUNDS: UnionBounds = UnionBounds {
    first_slots: None,
    max_doublings: UNION_MAX_DOUBLINGS,
    max_bytes: UNION_MAX_BYTES,
};

/// The membership union: an open-addressed table like [`KeySet`], each key
/// once with its membership bits. See the [module docs](self).
struct MemberSet {
    hasher: RandomState,
    mask: usize,
    slots: Vec<Slot>,
    /// Distinct keys.
    len: usize,
}

impl MemberSet {
    /// A built union moved into a one-element `Vec` allocated fallibly
    /// (a failure is [`UnionAbsent::Alloc`]), or the reason there is none.
    fn out_of_line(built: Result<Self, UnionAbsent>) -> (Vec<Self>, UnionAbsent) {
        match built {
            Ok(set) => {
                let mut one = Vec::new();
                if one.try_reserve_exact(1).is_err() {
                    return (Vec::new(), UnionAbsent::Alloc);
                }
                // Within the reserved capacity: no allocation here.
                one.push(set);
                (one, UnionAbsent::NotNeeded)
            }
            Err(absent) => (Vec::new(), absent),
        }
    }

    /// The union of a subscription's two sets, already built as `owners`
    /// and `accounts` from `view`.
    fn for_subscription(
        owners: &KeySet,
        accounts: &KeySet,
        view: &SubscribeView<'_>,
        bounds: UnionBounds,
    ) -> Result<Self, UnionAbsent> {
        if owners.len == 0 || accounts.len == 0 {
            return Err(UnionAbsent::NotNeeded);
        }
        Self::build(view.owner_programs, view.accounts, bounds)
    }

    fn build(
        owners: Keys<'_>,
        accounts: Keys<'_>,
        bounds: UnionBounds,
    ) -> Result<Self, UnionAbsent> {
        let mut slots_len = match bounds.first_slots {
            Some(slots) => slots,
            None => owners
                .len()
                .checked_add(accounts.len())
                .and_then(|count| count.checked_mul(2))
                .and_then(usize::checked_next_power_of_two)
                .ok_or(UnionAbsent::TooLarge)?
                .max(MIN_SLOTS),
        };
        for _ in 0..=bounds.max_doublings {
            let bytes = slots_len
                .checked_mul(std::mem::size_of::<Slot>())
                .ok_or(UnionAbsent::TooLarge)?;
            if bytes > bounds.max_bytes {
                return Err(UnionAbsent::TooLarge);
            }
            for _ in 0..SEEDS_PER_SIZE {
                if let Some(set) = Self::try_build(owners, accounts, slots_len)? {
                    return Ok(set);
                }
            }
            slots_len = slots_len.checked_mul(2).ok_or(UnionAbsent::TooLarge)?;
        }
        Err(UnionAbsent::ProbeLimit)
    }

    /// `Ok(None)` when a key did not fit within the probe limit.
    fn try_build(
        owners: Keys<'_>,
        accounts: Keys<'_>,
        slots_len: usize,
    ) -> Result<Option<Self>, UnionAbsent> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(slots_len)
            .map_err(|_| UnionAbsent::Alloc)?;
        slots.resize(slots_len, EMPTY);
        let mut set = Self {
            hasher: RandomState::new(),
            mask: slots_len.wrapping_sub(1),
            slots,
            len: 0,
        };
        let placed = owners.iter().all(|key| set.insert(key, MEMBER_OWNER))
            && accounts.iter().all(|key| set.insert(key, MEMBER_ACCOUNT));
        Ok(placed.then_some(set))
    }

    /// The tag of `hash`, its membership bits clear.
    fn tag(hash: u64) -> u64 {
        (hash | TAG_BIT) & !MEMBER_MASK
    }

    /// Places `key` with `bits`, or adds `bits` to it if already present.
    /// `false` if neither happened within the probe limit.
    fn insert(&mut self, key: &[u8; 32], bits: u64) -> bool {
        let hash = self.hasher.hash_one(key);
        let tag = Self::tag(hash);
        for index in 0..MAX_PROBES {
            let Some(slot) = self.slots.get_mut(position(hash, index, self.mask)) else {
                return false;
            };
            if slot.tag == 0 {
                *slot = Slot {
                    tag: tag | bits,
                    key: *key,
                };
                self.len = self.len.saturating_add(1);
                return true;
            }
            if slot.tag & !MEMBER_MASK == tag && slot.key == *key {
                slot.tag |= bits;
                return true;
            }
        }
        false
    }

    /// The membership bits of `key`; 0 for a key in neither set. At most
    /// [`MAX_PROBES`] slots.
    #[inline(always)]
    fn bits(&self, key: &[u8; 32]) -> u64 {
        let hash = self.hasher.hash_one(key);
        let tag = Self::tag(hash);
        for index in 0..MAX_PROBES {
            let Some(slot) = self.slots.get(position(hash, index, self.mask)) else {
                return 0;
            };
            if slot.tag == 0 {
                return 0;
            }
            if slot.tag & !MEMBER_MASK == tag && slot.key == *key {
                return slot.tag & MEMBER_MASK;
            }
        }
        0
    }
}

/// One subscription, immutable once built. A session starts with the
/// unsubscribed filter, under which only `BANK_STATUS` and `BANK_EVENT` are
/// published.
pub struct Filter {
    subscribed: bool,
    sub_version: u64,
    flags: u32,
    max_account_bytes: u32,
    owners: KeySet,
    accounts: KeySet,
    /// The optional membership union of `owners` and `accounts`: one
    /// element, or none. Out of line, so a filter grows by a `Vec` header
    /// and not by the union's metadata; its one element is allocated with
    /// `try_reserve_exact`, so a failure leaves the union absent and never
    /// aborts. An empty `Vec` is answered from its inline length, without
    /// following a pointer.
    union: Vec<MemberSet>,
    /// Why `union` is empty; meaningless when it is not.
    union_absent: UnionAbsent,
}

impl Filter {
    /// The filter of a session before its first Subscribe.
    pub fn unsubscribed(validator_max_account_bytes: u32) -> Self {
        Self {
            subscribed: false,
            sub_version: 0,
            flags: 0,
            max_account_bytes: validator_max_account_bytes,
            owners: KeySet::empty(),
            accounts: KeySet::empty(),
            union: Vec::new(),
            union_absent: UnionAbsent::NotNeeded,
        }
    }

    /// Builds the filter of a validated Subscribe body. The subscription can
    /// only lower the validator's account budget. Repeated keys are stored
    /// once.
    ///
    /// A subscription whose two sets were built also gets its membership
    /// union where it can (see the module docs); the result is `Ok` or
    /// `Err` exactly as without it.
    pub fn from_subscribe(
        view: &SubscribeView<'_>,
        validator_max_account_bytes: u32,
    ) -> Result<Self, FilterError> {
        let owners = KeySet::build(view.owner_programs)?;
        let accounts = KeySet::build(view.accounts)?;
        let (union, union_absent) = MemberSet::out_of_line(MemberSet::for_subscription(
            &owners,
            &accounts,
            view,
            UNION_BOUNDS,
        ));
        Ok(Self {
            subscribed: true,
            sub_version: view.header.sub_version,
            flags: view.header.flags,
            max_account_bytes: view
                .header
                .max_account_bytes
                .min(validator_max_account_bytes),
            owners,
            accounts,
            union,
            union_absent,
        })
    }

    pub fn is_subscribed(&self) -> bool {
        self.subscribed
    }

    pub fn sub_version(&self) -> u64 {
        self.sub_version
    }

    pub fn full_write_set(&self) -> bool {
        self.flags & SUB_FULL_WRITE_SET != 0
    }

    pub fn want_deshred(&self) -> bool {
        self.flags & SUB_WANT_DESHRED != 0
    }

    /// Whether the subscription requested all non-vote deshredded transactions
    /// regardless of the key filter (`SUB_DESHRED_ALL`).
    pub fn deshred_all(&self) -> bool {
        self.flags & SUB_DESHRED_ALL != 0
    }

    /// Bytes of account data a record may copy per account.
    pub fn max_account_bytes(&self) -> u32 {
        self.max_account_bytes
    }

    /// Distinct owner programs and accounts in the filter.
    pub fn len(&self) -> (usize, usize) {
        (self.owners.len, self.accounts.len)
    }

    pub fn is_empty(&self) -> bool {
        self.owners.len == 0 && self.accounts.len == 0
    }

    pub fn is_owner_program(&self, key: &[u8; 32]) -> bool {
        self.owners.contains(key)
    }

    pub fn is_account(&self, key: &[u8; 32]) -> bool {
        self.accounts.contains(key)
    }

    /// Whether a message key or a stored account's key selects a
    /// transaction: it is a subscribed owner program or a subscribed account.
    pub fn matches_key(&self, key: &[u8; 32]) -> bool {
        self.owners.contains(key) || self.accounts.contains(key)
    }

    /// Whether a stored account selects its transaction or standalone store:
    /// its key matches or its owner is a subscribed owner program.
    pub fn matches_account(&self, pubkey: &[u8; 32], owner: &[u8; 32]) -> bool {
        self.matches_key(pubkey) || self.owners.contains(owner)
    }

    /// Whether the data of a stored account is copied (otherwise the record
    /// carries it with `DATA_OMITTED`).
    pub fn wants_data(&self, pubkey: &[u8; 32], owner: &[u8; 32]) -> bool {
        self.full_write_set() || self.owners.contains(owner) || self.accounts.contains(pubkey)
    }
}

/// The membership union's read-only access (design 26.5). Nothing here
/// changes a filter or what the methods above answer.
impl Filter {
    /// Membership bit of a subscribed owner program in [`Self::membership`].
    pub const OWNER: u8 = 0b01;
    /// Membership bit of a subscribed account in [`Self::membership`].
    pub const ACCOUNT: u8 = 0b10;

    /// [`Self::matches_key`] for a message key: the same answer, from the
    /// union in one probe sequence when the filter has one, otherwise from
    /// the two sets exactly as `matches_key`.
    #[inline(always)]
    pub fn matches_message_key(&self, key: &[u8; 32]) -> bool {
        match self.union.first() {
            Some(union) => union.bits(key) != 0,
            None => self.matches_key(key),
        }
    }

    /// The membership bits ([`Self::OWNER`], [`Self::ACCOUNT`]) of `key`,
    /// for diagnostics and differential tests: `through_union` asks the
    /// union (`None` if the filter has none), otherwise the two sets, each
    /// probed. The filter is not changed either way.
    #[inline(always)]
    pub fn membership(&self, key: &[u8; 32], through_union: bool) -> Option<u8> {
        if through_union {
            let union = self.union.first()?;
            return Some(u8::try_from(union.bits(key)).unwrap_or(0));
        }
        let owner = if self.owners.contains(key) {
            Self::OWNER
        } else {
            0
        };
        let account = if self.accounts.contains(key) {
            Self::ACCOUNT
        } else {
            0
        };
        Some(owner | account)
    }

    /// Why the filter has no union (`"not-needed"`, `"too-large"`,
    /// `"alloc"` or `"probe-limit"`); `None` when it has one.
    pub fn union_absence(&self) -> Option<&'static str> {
        self.union.is_empty().then(|| self.union_absent.as_str())
    }

    /// The union's distinct keys and table slots; `None` without a union.
    pub fn union_footprint(&self) -> Option<(usize, usize)> {
        self.union
            .first()
            .map(|union| (union.len, union.slots.len()))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use {super::*, mev_api::wire::SubscribeHeader};

    fn key(tag: u8, index: u32) -> [u8; 32] {
        let mut key = [tag; 32];
        key[..4].copy_from_slice(&index.to_le_bytes());
        key
    }

    fn body(flags: u32, max: u32, owners: &[[u8; 32]], accounts: &[[u8; 32]]) -> Vec<u8> {
        let mut out = vec![0u8; 24 + 32 * (owners.len() + accounts.len())];
        let header = SubscribeHeader {
            sub_version: 7,
            flags,
            max_account_bytes: max,
            num_owner_programs: 0,
            num_accounts: 0,
        };
        let n = mev_api::wire::encode_subscribe(&mut out, &header, owners, accounts).unwrap();
        assert_eq!(n, out.len());
        out
    }

    #[test]
    fn unsubscribed_matches_nothing() {
        let filter = Filter::unsubscribed(100);
        assert!(!filter.is_subscribed());
        assert!(filter.is_empty());
        assert!(!filter.matches_key(&[0; 32]));
        assert!(!filter.wants_data(&[1; 32], &[2; 32]));
        assert_eq!(filter.max_account_bytes(), 100);
    }

    #[test]
    fn membership_uses_the_full_key() {
        let owners = [key(1, 0)];
        let accounts = [key(2, 0), key(2, 1)];
        let bytes = body(0, 10, &owners, &accounts);
        let view = SubscribeView::parse(&bytes).unwrap();
        let filter = Filter::from_subscribe(&view, 65_536).unwrap();
        assert!(filter.is_subscribed());
        assert_eq!(filter.sub_version(), 7);
        assert_eq!(filter.max_account_bytes(), 10);
        assert_eq!(filter.len(), (1, 2));
        assert!(filter.is_owner_program(&owners[0]));
        assert!(!filter.is_account(&owners[0]));
        assert!(filter.is_account(&accounts[1]));
        // Every single-bit change of a subscribed key is a different key.
        for byte in 0..32 {
            for bit in 0..8 {
                let mut other = accounts[0];
                other[byte] ^= 1 << bit;
                if other != accounts[1] {
                    assert!(!filter.matches_key(&other), "byte {byte} bit {bit}");
                }
            }
        }
        assert!(filter.matches_account(&[9; 32], &owners[0]));
        assert!(!filter.matches_account(&[9; 32], &[8; 32]));
        assert!(filter.wants_data(&[9; 32], &owners[0]));
        assert!(filter.wants_data(&accounts[0], &[8; 32]));
        assert!(!filter.wants_data(&[9; 32], &[8; 32]));
    }

    #[test]
    fn budget_cannot_be_raised_and_flags_are_read() {
        let bytes = body(
            SUB_FULL_WRITE_SET | SUB_WANT_DESHRED | 0x8000_0000,
            u32::MAX,
            &[],
            &[],
        );
        let view = SubscribeView::parse(&bytes).unwrap();
        let filter = Filter::from_subscribe(&view, 4096).unwrap();
        assert_eq!(filter.max_account_bytes(), 4096);
        assert!(filter.full_write_set() && filter.want_deshred());
        assert!(filter.is_subscribed() && filter.is_empty());
        assert!(filter.wants_data(&[1; 32], &[2; 32]));
        assert!(!filter.matches_key(&[1; 32]));
    }

    #[test]
    fn repeated_keys_are_stored_once() {
        let accounts: Vec<[u8; 32]> = (0..1000).map(|i| key(3, i % 10)).collect();
        let bytes = body(0, 0, &[], &accounts);
        let view = SubscribeView::parse(&bytes).unwrap();
        let filter = Filter::from_subscribe(&view, 0).unwrap();
        assert_eq!(filter.len(), (0, 10));
        for i in 0..10 {
            assert!(filter.is_account(&key(3, i)));
        }
        assert!(!filter.is_account(&key(3, 10)));
    }

    #[test]
    fn maximum_subscription_builds_and_every_key_is_found() {
        let owners: Vec<[u8; 32]> = (0..256).map(|i| key(4, i)).collect();
        let accounts: Vec<[u8; 32]> = (0..65_536).map(|i| key(5, i)).collect();
        let bytes = body(0, 0, &owners, &accounts);
        let view = SubscribeView::parse(&bytes).unwrap();
        let filter = Filter::from_subscribe(&view, 0).unwrap();
        assert_eq!(filter.len(), (256, 65_536));
        assert!(owners.iter().all(|k| filter.is_owner_program(k)));
        assert!(accounts.iter().all(|k| filter.is_account(k)));
        assert!((0..65_536).all(|i| !filter.is_account(&key(6, i))));
        // Load is at most 0.5 and the table stayed within the growth bound.
        let slots = filter.accounts.slots.len();
        assert!((2 * 65_536..=(2 * 65_536) << MAX_DOUBLINGS).contains(&slots));
    }

    #[test]
    fn lookups_never_exceed_the_probe_limit() {
        // A full table makes every miss walk the whole probe sequence; the
        // sequence visits distinct slots and stops at the limit.
        let mut seen = std::collections::HashSet::new();
        for index in 0..MAX_PROBES {
            assert!(seen.insert(position(0xDEAD_BEEF_0000_0003, index, 1023)));
        }
        assert_eq!(seen.len(), MAX_PROBES);
        let none: [[u8; 32]; 0] = [];
        let mut set = KeySet::try_build(none.iter(), 16).unwrap().unwrap();
        let mut placed = 0u32;
        for i in 0..10_000u32 {
            if set.len == 16 {
                break;
            }
            if set.insert(&key(7, i)) {
                placed += 1;
            }
        }
        assert_eq!(set.len as u32, placed);
        // Whatever was refused is reported absent, not looped on.
        assert!(!set.contains(&key(8, 1)));
    }

    /// The membership union (design 26.5).
    mod union {
        use super::*;

        fn build(bytes: &[u8]) -> Filter {
            let view = SubscribeView::parse(bytes).unwrap();
            Filter::from_subscribe(&view, 65_536).unwrap()
        }

        /// The filter of `bytes` with its union rebuilt within `bounds`.
        fn build_within(bytes: &[u8], bounds: UnionBounds) -> Filter {
            let view = SubscribeView::parse(bytes).unwrap();
            let mut filter = Filter::from_subscribe(&view, 65_536).unwrap();
            (filter.union, filter.union_absent) = MemberSet::out_of_line(
                MemberSet::for_subscription(&filter.owners, &filter.accounts, &view, bounds),
            );
            filter
        }

        /// `keys` and every single-bit change of each of them.
        fn neighbours(keys: &[[u8; 32]]) -> Vec<[u8; 32]> {
            let mut out = keys.to_vec();
            for key in keys {
                for byte in 0..32 {
                    for bit in 0..8 {
                        let mut other = *key;
                        other[byte] ^= 1 << bit;
                        out.push(other);
                    }
                }
            }
            out
        }

        /// The union (when present), the two sets and the existing methods
        /// answer alike for every key of `keys`.
        fn agree(filter: &Filter, keys: &[[u8; 32]]) {
            for key in keys {
                let tables = filter.membership(key, false).unwrap();
                assert_eq!(tables & Filter::OWNER != 0, filter.is_owner_program(key));
                assert_eq!(tables & Filter::ACCOUNT != 0, filter.is_account(key));
                assert_eq!(tables & !(Filter::OWNER | Filter::ACCOUNT), 0);
                if let Some(union) = filter.membership(key, true) {
                    assert_eq!(union, tables, "{key:?}");
                }
                assert_eq!(filter.matches_message_key(key), filter.matches_key(key));
            }
        }

        #[test]
        fn a_key_in_both_sets_carries_both_bits() {
            let shared = key(9, 0);
            let owners = [key(1, 0), key(1, 1), shared];
            let accounts = [key(2, 0), shared, key(2, 0), key(2, 1)];
            let filter = build(&body(0, 10, &owners, &accounts));
            assert_eq!(filter.len(), (3, 3));
            assert_eq!(filter.union_absence(), None);
            assert_eq!(filter.union_footprint().map(|(keys, _)| keys), Some(5));
            let both = Filter::OWNER | Filter::ACCOUNT;
            assert_eq!(filter.membership(&shared, true), Some(both));
            assert_eq!(filter.membership(&shared, false), Some(both));
            assert_eq!(filter.membership(&key(1, 1), true), Some(Filter::OWNER));
            assert_eq!(filter.membership(&key(2, 1), true), Some(Filter::ACCOUNT));
            assert_eq!(filter.membership(&key(3, 0), true), Some(0));
            let mut keys = owners.to_vec();
            keys.extend_from_slice(&accounts);
            agree(&filter, &neighbours(&keys));
            // The existing answers are the sets' own.
            assert!(filter.matches_account(&[7; 32], &shared));
            assert!(filter.wants_data(&shared, &[7; 32]));
        }

        #[test]
        fn repeats_within_and_across_the_sets_are_one_key() {
            let shared = key(9, 9);
            let mut owners: Vec<[u8; 32]> = (0..200).map(|i| key(1, i % 5)).collect();
            owners.push(shared);
            let mut accounts: Vec<[u8; 32]> = (0..1000).map(|i| key(2, i % 10)).collect();
            accounts.extend(std::iter::repeat_n(shared, 50));
            let filter = build(&body(0, 0, &owners, &accounts));
            assert_eq!(filter.len(), (6, 11));
            assert_eq!(filter.union_footprint().map(|(keys, _)| keys), Some(16));
            let mut keys: Vec<[u8; 32]> = (0..12).map(|i| key(1, i)).collect();
            keys.extend((0..12).map(|i| key(2, i)));
            keys.push(shared);
            agree(&filter, &neighbours(&keys));
        }

        /// An empty set (or both, or no subscription) needs no union: the
        /// sets answer.
        #[test]
        fn a_filter_with_an_empty_set_has_no_union() {
            let owners = [key(1, 0), key(1, 1)];
            let accounts = [key(2, 0)];
            let unsubscribed = Filter::unsubscribed(100);
            let filters = [
                build(&body(0, 0, &owners, &[])),
                build(&body(0, 0, &[], &accounts)),
                build(&body(SUB_FULL_WRITE_SET, 0, &[], &[])),
            ];
            let mut keys = owners.to_vec();
            keys.extend_from_slice(&accounts);
            let keys = neighbours(&keys);
            for filter in filters.iter().chain(std::iter::once(&unsubscribed)) {
                assert_eq!(filter.union_absence(), Some("not-needed"));
                assert_eq!(filter.union_footprint(), None);
                assert_eq!(filter.membership(&key(1, 0), true), None);
                agree(filter, &keys);
            }
            assert!(filters[0].matches_message_key(&key(1, 1)));
            assert!(!filters[0].matches_message_key(&key(2, 0)));
            assert!(filters[1].matches_message_key(&key(2, 0)));
            assert!(!unsubscribed.matches_message_key(&key(1, 0)));
        }

        /// A union that cannot be built leaves the filter as it is without
        /// the feature: accepted, the same sets and answers, from the sets.
        #[test]
        fn a_failed_union_leaves_the_filter_as_before() {
            let owners: Vec<[u8; 32]> = (0..40).map(|i| key(1, i)).collect();
            let accounts: Vec<[u8; 32]> = (0..60).map(|i| key(2, i)).collect();
            let bytes = body(0, 0, &owners, &accounts);
            assert_eq!(build(&bytes).union_absence(), None);
            let failures = [
                (
                    UnionBounds {
                        first_slots: None,
                        max_doublings: UNION_MAX_DOUBLINGS,
                        max_bytes: 100,
                    },
                    "too-large",
                ),
                (
                    // 100 distinct keys cannot fit 16 slots.
                    UnionBounds {
                        first_slots: Some(16),
                        max_doublings: 0,
                        max_bytes: usize::MAX,
                    },
                    "probe-limit",
                ),
                (
                    // Beyond what a `Vec` can hold: refused before any
                    // memory is touched.
                    UnionBounds {
                        first_slots: Some(1 << 58),
                        max_doublings: 0,
                        max_bytes: usize::MAX,
                    },
                    "alloc",
                ),
            ];
            let mut keys = owners.clone();
            keys.extend_from_slice(&accounts);
            let probes = neighbours(&keys[..4]);
            for (bounds, reason) in failures {
                let filter = build_within(&bytes, bounds);
                assert!(filter.is_subscribed());
                assert_eq!(filter.len(), (40, 60));
                assert_eq!(filter.union_absence(), Some(reason));
                assert_eq!(filter.union_footprint(), None);
                assert_eq!(filter.membership(&keys[0], true), None);
                assert!(keys.iter().all(|key| filter.matches_message_key(key)));
                agree(&filter, &keys);
                agree(&filter, &probes);
            }
        }

        #[test]
        fn the_largest_subscription_has_a_bounded_union() {
            let owners: Vec<[u8; 32]> = (0..256).map(|i| key(4, i)).collect();
            let accounts: Vec<[u8; 32]> = (0..65_536).map(|i| key(5, i)).collect();
            let filter = build(&body(0, 0, &owners, &accounts));
            assert_eq!(filter.union_absence(), None);
            let (keys, slots) = filter.union_footprint().unwrap();
            assert_eq!(keys, 65_792);
            assert!((262_144..=524_288).contains(&slots), "{slots}");
            assert!(slots * std::mem::size_of::<Slot>() <= UNION_MAX_BYTES);
            assert!(
                owners
                    .iter()
                    .all(|k| filter.membership(k, true) == Some(Filter::OWNER))
            );
            assert!(
                accounts
                    .iter()
                    .all(|k| filter.membership(k, true) == Some(Filter::ACCOUNT))
            );
            assert!((0..65_536).all(|i| filter.membership(&key(6, i), true) == Some(0)));
            assert!((0..65_536).all(|i| !filter.matches_message_key(&key(6, i))));
        }

        /// The union is out of line: a filter grows by a `Vec` header and a
        /// byte, not by the union's metadata (`Filter` is carried by value
        /// in the control thread's subscribe action).
        #[test]
        fn the_union_is_out_of_line() {
            assert_eq!(std::mem::size_of::<Vec<MemberSet>>(), 24);
            assert!(
                std::mem::size_of::<Filter>() <= 2 * std::mem::size_of::<KeySet>() + 48,
                "{}",
                std::mem::size_of::<Filter>()
            );
        }

        /// A full union table answers a missing key within the probe limit.
        #[test]
        fn union_lookups_never_exceed_the_probe_limit() {
            let bytes = body(0, 0, &[], &[]);
            let view = SubscribeView::parse(&bytes).unwrap();
            let mut set = MemberSet::try_build(view.owner_programs, view.accounts, 16)
                .unwrap()
                .unwrap();
            let mut placed = 0usize;
            for i in 0..10_000u32 {
                if set.len == 16 {
                    break;
                }
                if set.insert(&key(7, i), MEMBER_ACCOUNT) {
                    placed += 1;
                }
            }
            assert_eq!(set.len, placed);
            assert_eq!(set.bits(&key(8, 1)), 0);
            // A second insertion adds a bit, not a key.
            let first = key(7, 0);
            if set.bits(&first) != 0 {
                assert!(set.insert(&first, MEMBER_OWNER));
                assert_eq!(set.len, placed);
                assert_eq!(set.bits(&first), MEMBER_MASK);
            }
        }
    }
}
