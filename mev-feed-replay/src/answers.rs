//! What the host asks of the replay: the answers of the query channel and
//! the bank status.

use {
    crate::{
        files::Files,
        model::{BankKey, Found, Key, Model, Version},
    },
    mev_api::wire::{BankStatus, ChangedScope},
    mev_host::{
        AccountsAnswer, AccountsRead, BankList, BankListEntry, ChangedAnswer, QueriedAccount,
        QuerySource, StatusSource,
    },
    std::{
        collections::BTreeSet,
        sync::{
            Arc, Mutex, MutexGuard, PoisonError,
            atomic::{AtomicU64, Ordering::SeqCst},
        },
    },
};

/// How to answer where the recording does not settle it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Leniency {
    /// Give an account of which later writes would not be recorded as it
    /// was last known.
    pub stale: bool,
    /// Report an account of which nothing is known as one that does not
    /// exist.
    pub missing: bool,
    /// Report an account that was closed or did not exist as still missing,
    /// although its creation by a program that is not subscribed would not
    /// have been recorded.
    pub still_missing: bool,
}

/// What the replay and the host's threads share.
#[derive(Debug)]
pub struct World {
    model: Mutex<Model>,
    files: Files,
    leniency: Leniency,
    status: Mutex<Option<BankStatus>>,
    /// Requests being answered.
    open: AtomicU64,
    unanswered: Mutex<BTreeSet<Key>>,
    /// Accounts answered by [`Leniency`].
    pub stale: AtomicU64,
    pub assumed_missing: AtomicU64,
    pub still_missing: AtomicU64,
    /// Data that could not be read from a file.
    pub read_errors: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl World {
    pub fn new(model: Model, files: Files, leniency: Leniency) -> Self {
        Self {
            model: Mutex::new(model),
            files,
            leniency,
            status: Mutex::new(None),
            open: AtomicU64::new(0),
            unanswered: Mutex::new(BTreeSet::new()),
            stale: AtomicU64::new(0),
            assumed_missing: AtomicU64::new(0),
            still_missing: AtomicU64::new(0),
            read_errors: AtomicU64::new(0),
        }
    }

    /// Never held while data is read from a file.
    pub fn model(&self) -> MutexGuard<'_, Model> {
        lock(&self.model)
    }

    pub fn set_status(&self, status: BankStatus) {
        *lock(&self.status) = Some(status);
    }

    /// Whether a request is being answered: from the moment its answer is
    /// looked for until the reply is out.
    pub fn busy(&self) -> bool {
        self.open.load(SeqCst) > 0
    }

    /// Keys that a `GetAccounts` could not be told about.
    pub fn unanswered(&self) -> BTreeSet<Key> {
        lock(&self.unanswered).clone()
    }

    /// The accounts of `keys` up to the first one without an answer.
    fn read(
        &self,
        bank: BankKey,
        versions: Vec<(Key, Found)>,
        limit: usize,
    ) -> Vec<Option<Account>> {
        let mut accounts = Vec::with_capacity(versions.len());
        let mut read = 0usize;
        for (key, found) in versions {
            let version = match found {
                Found::Unknown => break,
                Found::Missing => {
                    accounts.push(None);
                    continue;
                }
                Found::Account(version) => version,
            };
            let mut data = Vec::new();
            if let Err(error) = self.files.read(&version.data, &mut data) {
                log_read_error(&self.read_errors, bank, &error);
                lock(&self.unanswered).insert(key);
                break;
            }
            read = read.saturating_add(data.len());
            accounts.push(Some(Account { version, data }));
            if read > limit {
                break;
            }
        }
        accounts
    }
}

fn log_read_error(count: &AtomicU64, bank: BankKey, error: &std::io::Error) {
    if count.fetch_add(1, SeqCst) == 0 {
        eprintln!(
            "replay: an account as of slot {} could not be read: {error}",
            bank.0
        );
    }
}

/// The world as the host sees it.
#[derive(Clone, Debug)]
pub struct Answers(pub Arc<World>);

/// Counts one open request until it is dropped.
struct Open(Arc<World>);

impl Open {
    fn new(world: &Arc<World>) -> Self {
        world.open.fetch_add(1, SeqCst);
        Self(Arc::clone(world))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, SeqCst);
    }
}

struct Account {
    version: Version,
    data: Vec<u8>,
}

struct Reply {
    bank: BankKey,
    frozen: bool,
    accounts: Vec<Option<Account>>,
    _open: Open,
}

impl AccountsRead for Reply {
    fn bank(&self) -> (u64, u64) {
        self.bank
    }

    fn frozen(&self) -> bool {
        self.frozen
    }

    fn len(&self) -> usize {
        self.accounts.len()
    }

    fn account(&self, index: usize) -> Option<QueriedAccount<'_>> {
        let account = self.accounts.get(index)?.as_ref()?;
        Some(QueriedAccount {
            owner: account.version.owner,
            lamports: account.version.lamports,
            executable: account.version.executable,
            data: &account.data,
        })
    }
}

impl StatusSource for Answers {
    fn bank_status(&self) -> Option<BankStatus> {
        *lock(&self.0.status)
    }
}

impl QuerySource for Answers {
    fn banks(&self) -> BankList {
        let model = self.0.model();
        let root = model.root().unwrap_or_default();
        let banks = model
            .banks()
            .into_iter()
            .map(|((slot, bank_id), bank)| BankListEntry {
                slot,
                bank_id,
                parent_slot: bank.parent.0,
                parent_bank_id: bank.parent.1,
                frozen: bank.frozen,
            })
            .collect();
        BankList {
            root_slot: root.0,
            root_bank_id: root.1,
            banks,
        }
    }

    /// The model has only banks that descend from the root, so one that the
    /// root has passed is not found, as in the validator.
    fn accounts(
        &self,
        bank: Option<(u64, u64)>,
        keys: &[[u8; 32]],
        max_data_bytes: usize,
    ) -> AccountsAnswer {
        let open = Open::new(&self.0);
        let leniency = self.0.leniency;
        let (bank, frozen, versions) = {
            let model = self.0.model();
            let Some(bank) = bank.or(model.root()) else {
                return AccountsAnswer::BankNotFound;
            };
            let Some(state) = model.bank(&bank) else {
                return AccountsAnswer::BankNotFound;
            };
            let mut versions = Vec::with_capacity(keys.len());
            for key in keys {
                let answer = model.find(bank, key);
                let found = match (answer.found, answer.stale) {
                    (Found::Unknown, _) if leniency.missing => {
                        self.0.assumed_missing.fetch_add(1, SeqCst);
                        Found::Missing
                    }
                    (Found::Missing, Some(_)) if leniency.still_missing => {
                        self.0.still_missing.fetch_add(1, SeqCst);
                        Found::Missing
                    }
                    (found, Some(_)) if leniency.stale => {
                        self.0.stale.fetch_add(1, SeqCst);
                        found
                    }
                    (found, None) => found,
                    (_, Some(_)) => Found::Unknown,
                };
                if found == Found::Unknown {
                    lock(&self.0.unanswered).insert(*key);
                }
                versions.push((*key, found));
            }
            (bank, state.frozen, versions)
        };
        AccountsAnswer::Read(Box::new(Reply {
            bank,
            frozen,
            accounts: self.0.read(bank, versions, max_data_bytes),
            _open: open,
        }))
    }

    /// The feed does not say which accounts a bank stored.
    fn changed(&self, _scope: ChangedScope, _owners: &[[u8; 32]]) -> ChangedAnswer {
        ChangedAnswer::NotAvailable {
            root: self.0.model().root().unwrap_or_default(),
        }
    }
}
