//! The query channel end to end (design 5.7): the real placeholder module
//! in the real runner asks the real host (`mev-host`), whose `mevQuery`
//! thread answers from a source of this test. The module rebuilds its bank
//! tree from `GetBanks` and reads its account from the root it then names
//! in `GetAccounts`, also after a reply that says `BANK_PASSED`.

use {
    super::{
        ACCOUNT, EXIT_CLEAN, OWNER, Runner, RunnerArgs, TempDir, field,
        harness::{SOCKET_NAME, layout_config, limits},
        placeholder_sets, wait_until,
    },
    mev_api::{
        abi::monotonic_ns,
        wire::{BankStatus, ChangedScope, FeedPrefix},
    },
    mev_host::{
        AccountsAnswer, AccountsRead, BankList, BankListEntry, ChangedAccount, ChangedAnswer,
        ChangedBank, ChangedRead, ChangedState, Host, HostConfig, QueriedAccount, QuerySource,
        StatusSource,
    },
    std::sync::{Arc, Mutex},
};

/// The root of the fake validator's bank forks, a child of it that is
/// live, and one that is frozen.
const ROOT: (u64, u64) = (10, 5);
const CHILD: (u64, u64) = (11, 6);
const TIP: (u64, u64) = (12, 7);

/// Bank and keys of one `GetAccounts`.
type Call = (Option<(u64, u64)>, Vec<[u8; 32]>);

/// Bank forks with these three banks; the placeholder's account exists in
/// the frozen ones. The first `GetAccounts` is answered as if the root had
/// left the bank's chain during the read.
struct Source {
    calls: Mutex<Vec<Call>>,
    /// Scope and owner programs of every `GetChangedAccounts`.
    changed_calls: Mutex<Vec<(ChangedScope, Vec<[u8; 32]>)>>,
}

/// What the banks above a slot stored: the root, rooted and frozen, with
/// the placeholder's account, and the child, which still stores.
struct Changes;

const CHANGED_BANKS: [ChangedBank; 2] = [
    ChangedBank {
        slot: ROOT.0,
        bank_id: ROOT.1,
        rooted: true,
        state: ChangedState::Frozen,
    },
    ChangedBank {
        slot: CHILD.0,
        bank_id: CHILD.1,
        rooted: false,
        state: ChangedState::NotFrozen,
    },
];

impl ChangedRead for Changes {
    fn root(&self) -> (u64, u64) {
        ROOT
    }

    fn banks(&self) -> &[ChangedBank] {
        &CHANGED_BANKS
    }

    fn accounts(&self, index: usize, out: &mut Vec<ChangedAccount>) {
        out.clear();
        if index == 0 {
            out.push(ChangedAccount {
                key: ACCOUNT,
                owner: OWNER,
                lamports: 1_000,
                data_len: 64,
            });
        }
    }
}

struct Read;

impl AccountsRead for Read {
    fn bank(&self) -> (u64, u64) {
        TIP
    }

    fn frozen(&self) -> bool {
        true
    }

    fn len(&self) -> usize {
        1
    }

    fn account(&self, index: usize) -> Option<QueriedAccount<'_>> {
        (index == 0).then_some(QueriedAccount {
            owner: OWNER,
            lamports: 1_000,
            executable: false,
            data: &[7; 64],
        })
    }
}

impl QuerySource for Source {
    fn banks(&self) -> BankList {
        BankList {
            root_slot: ROOT.0,
            root_bank_id: ROOT.1,
            banks: vec![
                BankListEntry {
                    slot: ROOT.0,
                    bank_id: ROOT.1,
                    parent_slot: 9,
                    parent_bank_id: 4,
                    frozen: true,
                },
                BankListEntry {
                    slot: CHILD.0,
                    bank_id: CHILD.1,
                    parent_slot: ROOT.0,
                    parent_bank_id: ROOT.1,
                    frozen: false,
                },
                BankListEntry {
                    slot: TIP.0,
                    bank_id: TIP.1,
                    parent_slot: ROOT.0,
                    parent_bank_id: ROOT.1,
                    frozen: true,
                },
            ],
        }
    }

    fn accounts(
        &self,
        bank: Option<(u64, u64)>,
        keys: &[[u8; 32]],
        _max_data_bytes: usize,
    ) -> AccountsAnswer {
        let mut calls = self.calls.lock().unwrap();
        calls.push((bank, keys.to_vec()));
        if bank != Some(TIP) {
            AccountsAnswer::BankNotFound
        } else if calls.len() == 1 {
            AccountsAnswer::BankPassed {
                slot: TIP.0,
                bank_id: TIP.1,
                read_bytes: 64,
            }
        } else {
            AccountsAnswer::Read(Box::new(Read))
        }
    }

    fn changed(&self, scope: ChangedScope, owners: &[[u8; 32]]) -> ChangedAnswer {
        self.changed_calls
            .lock()
            .unwrap()
            .push((scope, owners.to_vec()));
        match scope {
            ChangedScope::FromSlot(_) => ChangedAnswer::Read(Box::new(Changes)),
            ChangedScope::Bank { .. } => ChangedAnswer::NotAvailable { root: ROOT },
        }
    }
}

/// A `BANK_STATUS` that changes every 10 ms: the placeholder retries in
/// its feed callback, so it needs records to arrive.
struct Ticks;

impl StatusSource for Ticks {
    fn bank_status(&self) -> Option<BankStatus> {
        Some(BankStatus {
            prefix: FeedPrefix {
                slot: CHILD.0,
                bank_id: CHILD.1,
                ..FeedPrefix::ZERO
            },
            parent_slot: ROOT.0,
            root_slot: ROOT.0,
            tick_height: monotonic_ns() / 10_000_000,
            max_tick_height: u64::MAX,
            ..BankStatus::ZERO
        })
    }
}

#[test]
fn the_placeholder_reads_through_get_banks_and_get_accounts() {
    let dir = TempDir::new("queries");
    let mut config = HostConfig::new(dir.path().join(SOCKET_NAME));
    config.layout = layout_config();
    config.limits = limits();
    let socket = config.socket_path.clone();
    let host = Arc::new(Host::new(config).unwrap());
    let source = Arc::new(Source {
        calls: Mutex::new(Vec::new()),
        changed_calls: Mutex::new(Vec::new()),
    });
    host.set_query_source(Some(Arc::clone(&source) as Arc<dyn QuerySource>));
    host.set_status_source(Some(Arc::new(Ticks)));
    host.start_service().unwrap();
    host.start_query().unwrap();
    host.start_accepting().unwrap();

    let args = RunnerArgs::placeholder("spin", &placeholder_sets());
    let mut runner = Runner::spawn(&socket, &args);
    runner.wait_for_line("startup GetBanks", |line| {
        line.contains("attached generation 1, K=6; startup GetBanks -> 0")
    });
    // The tree from a `GetBanks` reply, the account from a complete
    // `GetAccounts` reply, after one that installed nothing. Banks were
    // live at the attach, so it is read from the frozen one at the tip. The
    // root stays below that here: the module does not call itself settled.
    let state = runner.wait_for_line("the module to have read its account", |line| {
        line.contains("placeholder: state trusted=0 tree_trusted=1 ")
            && field(line, " baselines=") == 1
    });
    assert_eq!(field(&state, " read_owed="), 1, "{state}");
    assert_eq!(field(&state, " baselines="), 1, "{state}");
    assert_eq!(field(&state, " rejects="), 1, "{state}");
    assert_eq!(field(&state, " timeouts="), 0, "{state}");
    assert_eq!(field(&state, " rebuilds="), 1, "{state}");
    // The runner's startup `GetBanks` is not the module's.
    assert_eq!(field(&state, " foreign_replies="), 1, "{state}");

    // Both requests named the newest frozen bank of the tree the module had
    // built, by slot and bank id, and its one account.
    let calls = source.calls.lock().unwrap().clone();
    assert_eq!(calls, vec![(Some(TIP), vec![ACCOUNT]); 2]);
    // Without `changed_back` the module asks for no changed accounts.
    assert!(source.changed_calls.lock().unwrap().is_empty());
    let totals = host.query_totals();
    assert_eq!((totals.get_banks, totals.get_accounts), (2, 2));
    assert_eq!((totals.bank_passed, totals.bank_not_found), (1, 0));
    assert_eq!(
        (totals.aborted, totals.faults, totals.request_losses),
        (0, 0, 0)
    );
    // Two `BANKS_REPLY`, one `BANK_PASSED`, one reply with the account.
    assert_eq!(totals.records, 4);
    assert_eq!(totals.read_bytes, 128);

    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    wait_until(None, "the host to see the end", || !host.status().attached);
    host.shutdown();
    let summary = runner.line_starting("placeholder: final ");
    assert!(summary.contains(" queries_unavailable=0 "), "{summary}");
    let stats = runner.line_starting("mev-runner stats:");
    // `QUERY_REPLY` and `BANKS_REPLY` reached the module.
    assert!(
        stats.contains(" 6:2 ") || stats.contains(" 6:2]"),
        "{stats}"
    );
    assert!(stats.contains("10:2"), "{stats}");
    // The startup `GetBanks`, the module's own, and its two `GetAccounts`.
    assert!(
        stats.contains(" query=[sent:4 dropped:0 invalid:0 unavailable:0] "),
        "{stats}"
    );
}

/// `GetChangedAccounts` end to end, at this build's protocol on both sides: with
/// `changed_back` the placeholder, once settled, asks from that many slots
/// below its root for its owner program, the runner passes the request on,
/// `mevQuery` answers from the source, and the module counts what the
/// `CHANGED_REPLY` records name.
#[test]
fn the_placeholder_asks_what_changed_once_it_is_settled() {
    let dir = TempDir::new("changed");
    let mut config = HostConfig::new(dir.path().join(SOCKET_NAME));
    config.layout = layout_config();
    config.limits = limits();
    let socket = config.socket_path.clone();
    let host = Arc::new(Host::new(config).unwrap());
    let source = Arc::new(Source {
        calls: Mutex::new(Vec::new()),
        changed_calls: Mutex::new(Vec::new()),
    });
    host.set_query_source(Some(Arc::clone(&source) as Arc<dyn QuerySource>));
    host.set_status_source(Some(Arc::new(Ticks)));
    host.start_service().unwrap();
    host.start_query().unwrap();
    host.start_accepting().unwrap();

    let mut sets = placeholder_sets();
    sets.push("changed_back=3".to_string());
    let args = RunnerArgs::placeholder("spin", &sets);
    let mut runner = Runner::spawn(&socket, &args);
    runner.wait_for_line("the negotiated version", |line| {
        let minor = mev_api::control::PROTOCOL_MINOR;
        line.contains(&format!(
            "generation 1 runs protocol 1.{minor} (validator 1.{minor})"
        ))
    });
    let changed = runner.wait_for_line("the reply to be counted", |line| {
        line.contains("placeholder: changed ") && line.contains(" complete=1 ")
    });
    for (name, value) in [
        (" asked=", 1),
        (" by_id=", 0),
        (" not_available=", 0),
        (" aborted=", 0),
        (" banks=", 2),
        (" rooted=", 1),
        (" not_frozen=", 1),
        (" discarded=", 0),
        (" gone=", 0),
        (" accounts=", 1),
        (" unavailable=", 0),
        (" timeouts=", 0),
    ] {
        assert_eq!(field(&changed, name), value, "{name}: {changed}");
    }
    // One request, from three slots below the root, for the one owner
    // program. The child is not frozen in the module's tree either, so it
    // is not asked for by id.
    assert_eq!(
        *source.changed_calls.lock().unwrap(),
        [(ChangedScope::FromSlot(ROOT.0 - 3), vec![OWNER])]
    );
    let totals = host.query_totals();
    assert_eq!(
        (
            totals.get_changed_accounts,
            totals.changed_accounts,
            totals.not_available
        ),
        (1, 1, 0)
    );
    assert_eq!((totals.aborted, totals.faults), (0, 0));
    assert_eq!(host.status().query.get_changed_accounts, 1);

    runner.signal(libc::SIGTERM);
    assert_eq!(runner.wait_exit(), EXIT_CLEAN);
    wait_until(None, "the host to see the end", || !host.status().attached);
    host.shutdown();
    let stats = runner.line_starting("mev-runner stats:");
    // One record for each bank.
    assert!(stats.contains("11:2"), "{stats}");
    assert!(
        stats.contains(" query=[sent:5 dropped:0 invalid:0 unavailable:0] "),
        "{stats}"
    );
}
