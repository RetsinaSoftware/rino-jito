//! `mev-snapshot-fill` on the archives of a running validator.
//!
//! A one-node cluster makes full and incremental snapshot archives while
//! accounts are opened, changed and closed. The tool reads them beside the
//! running validator. What it finds must be, account by account, what the
//! validator's own bank had at that slot, for every owner there is. That
//! bank is read when it is the root, so before the validator cleans it.
//!
//! The module's check is here as well: the bank hashes in the archive are
//! those of the validator's sysvar, and those of another one are not.
#![cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
#![allow(clippy::arithmetic_side_effects)]

use {
    agave_snapshots::{SnapshotInterval, snapshot_archive_info::SnapshotArchiveInfoGetter},
    mev_pool_cache::fill::{
        Filter, Next, REQUEST_NAME, RESULT_NAME, Request, Results, SLOT_HASHES, Same,
        SlotHashKeeper, Term, write_request,
    },
    mev_snapshot_fill::{
        fill::{Job, LeftOut, Source, open},
        sums::Sums,
    },
    serial_test::serial,
    solana_account::ReadableAccount,
    solana_gossip::contact_info::Protocol,
    solana_keypair::Keypair,
    solana_local_cluster::{
        cluster_tests::TpuSender,
        integration_tests::{DEFAULT_NODE_STAKE, SnapshotValidatorConfig},
        local_cluster::{ClusterConfig, LocalCluster},
        validator_configs::make_identical_validator_configs,
    },
    solana_net_utils::SocketAddrSpace,
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_runtime::bank::Bank,
    solana_signer::Signer,
    std::{
        collections::BTreeMap,
        num::NonZeroU64,
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::{Duration, Instant},
    },
};

const FULL_SLOTS: u64 = 100;
const INCREMENTAL_SLOTS: u64 = 10;
const LAMPORTS: u64 = 1_000_000_000;

type Accounts = BTreeMap<[u8; 32], ([u8; 32], u64, Vec<u8>)>;

/// What the validator had at a root.
struct Root {
    accounts: Accounts,
    bank_hash: [u8; 32],
    slot_hashes: Vec<u8>,
}

fn read_root(bank: &Bank) -> Root {
    let mut accounts = Accounts::new();
    bank.scan_all_accounts(|found| {
        if let Some((key, account, _)) = found
            && account.lamports() != 0
        {
            let value = (
                account.owner().to_bytes(),
                account.lamports(),
                account.data().to_vec(),
            );
            accounts.insert(key.to_bytes(), value);
        }
    })
    .unwrap();
    let sysvar = bank.get_account(&Pubkey::new_from_array(SLOT_HASHES));
    Root {
        accounts,
        bank_hash: bank.hash().to_bytes(),
        slot_hashes: sysvar.unwrap().data().to_vec(),
    }
}

/// The accounts of the result, after its header was checked.
fn read_result(path: &Path) -> Accounts {
    let mut results = Results::open(path).unwrap();
    let mut accounts = Accounts::new();
    loop {
        match results.next().unwrap() {
            Next::Entry(entry) => {
                let value = (entry.owner, entry.lamports, entry.data);
                assert!(accounts.insert(entry.key, value).is_none());
            }
            Next::End(_) => return accounts,
        }
    }
}

struct Fill<'a> {
    dir: PathBuf,
    shred_version: u16,
    owners: Vec<[u8; 32]>,
    roots: &'a Mutex<BTreeMap<u64, Root>>,
}

impl Fill<'_> {
    /// Reads the archives, checks what the result says of the bank, and
    /// returns its accounts.
    fn run(&self, source: Source, slot: u64, has_through: Option<u64>) -> Accounts {
        let request = Request {
            number: slot,
            refused: None,
            shred_version: u32::from(self.shred_version),
            least_slot: slot,
            has_through,
            filter: Filter {
                terms: self.owners.iter().copied().map(Term::owner).collect(),
            },
        };
        write_request(&self.dir.join(REQUEST_NAME), &request).unwrap();
        static STOP: AtomicBool = AtomicBool::new(false);
        let sums = Sums::default();
        let archives = open(&source, &request, &sums, &LeftOut::default()).unwrap();
        let job = Job {
            dir: &self.dir,
            sums: &sums,
            bytes_per_second: None,
            max_bytes: 1 << 30,
            stop: &STOP,
            look: Duration::from_millis(50),
        };
        job.run(&request, &archives, &mut |line| println!("{line}"))
            .unwrap();

        let path = self.dir.join(RESULT_NAME);
        let results = Results::open(&path).unwrap();
        let header = results.header();
        let roots = self.roots.lock().unwrap();
        let root = &roots[&slot];
        assert_eq!((header.slot, header.bank_hash), (slot, root.bank_hash));
        // The bank hashes a module reads from this validator, at a root
        // before the archive and at the archive's own.
        for at in [slot - 3, slot] {
            let mut keeper = SlotHashKeeper::default();
            assert!(keeper.keep(at, &roots[&at].slot_hashes), "{at}");
            assert_eq!(keeper.compare(header, slot + 1), Same::Yes, "{at}");
            // The same slot of another ledger.
            let mut other = roots[&at].slot_hashes.clone();
            other[16] ^= 1;
            let mut keeper = SlotHashKeeper::default();
            assert!(keeper.keep(at, &other));
            assert!(matches!(keeper.compare(header, slot + 1), Same::No { .. }));
        }
        read_result(&path)
    }
}

#[test]
#[serial]
fn the_archives_of_a_running_validator_hold_what_its_bank_had() {
    agave_logger::setup_with_default("error");
    let interval = |slots| SnapshotInterval::Slots(NonZeroU64::new(slots).unwrap());
    let snapshots =
        SnapshotValidatorConfig::new(interval(FULL_SLOTS), interval(INCREMENTAL_SLOTS), 2);
    let mut config = ClusterConfig {
        node_stakes: vec![DEFAULT_NODE_STAKE],
        validator_configs: make_identical_validator_configs(&snapshots.validator_config, 1),
        ..ClusterConfig::default()
    };
    let cluster = LocalCluster::new(&mut config, SocketAddrSpace::Unspecified);
    let (full_dir, incremental_dir) = (
        snapshots.full_snapshot_archives_dir.path(),
        snapshots.incremental_snapshot_archives_dir.path(),
    );

    // Keeps what every root had.
    let roots = Mutex::new(BTreeMap::new());
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        // Also when an assertion fails.
        struct Done<'a>(&'a AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let _done = Done(&done);
        let bank_forks = cluster.bank_forks();
        scope.spawn(|| {
            let bank_forks = bank_forks;
            while !done.load(Ordering::Relaxed) {
                let mut bank: Option<Arc<Bank>> = Some(bank_forks.read().unwrap().root_bank());
                // A step of the root can pass several banks.
                while let Some(root) = bank {
                    if roots.lock().unwrap().contains_key(&root.slot()) {
                        break;
                    }
                    let read = read_root(&root);
                    roots.lock().unwrap().insert(root.slot(), read);
                    bank = root.parent();
                }
                thread::sleep(Duration::from_millis(5));
            }
        });

        let rpc = RpcClient::new_with_commitment(
            format!("http://{}", cluster.entry_point_info.rpc().unwrap()),
            solana_commitment_config::CommitmentConfig::confirmed(),
        );
        let tpu = cluster.entry_point_info.tpu(Protocol::QUIC).unwrap();
        let sender = TpuSender::new();
        let payer = &cluster.funding_keypair;
        // Moves lamports at the cost of the payer, who signs as well.
        let pay = |from: &Keypair, to: &Pubkey, lamports: u64| {
            let instruction =
                solana_system_interface::instruction::transfer(&from.pubkey(), to, lamports);
            let message = solana_message::Message::new(&[instruction], Some(&payer.pubkey()));
            let blockhash = rpc.get_latest_blockhash().unwrap();
            let sign = |signers: &[&Keypair]| {
                let mut transaction =
                    solana_transaction::Transaction::new(signers, message.clone(), blockhash);
                sender
                    .send_transaction_with_retries(tpu, &rpc, signers, &mut transaction, 10)
                    .unwrap();
            };
            if from.pubkey() == payer.pubkey() {
                sign(&[payer]);
            } else {
                sign(&[payer, from]);
            }
        };
        let wait = |what: &str, done: &dyn Fn() -> bool| {
            let start = Instant::now();
            while !done() {
                assert!(start.elapsed() < Duration::from_secs(300), "no {what}");
                thread::sleep(Duration::from_millis(100));
            }
        };
        let pair_above = |slot: u64, base: Option<u64>| {
            let full = agave_snapshots::paths::get_highest_full_snapshot_archive_info(full_dir)?;
            let incremental =
                agave_snapshots::paths::get_highest_incremental_snapshot_archive_info(
                    incremental_dir,
                    full.slot(),
                )?;
            (incremental.slot() > slot && base.is_none_or(|base| base == full.slot()))
                .then(|| (full.slot(), incremental.slot(), full, incremental))
        };

        // Before the full archive: accounts that stay, change and close.
        let keys: Vec<Keypair> = (0..6).map(|_| Keypair::new()).collect();
        for key in &keys[..5] {
            pay(payer, &key.pubkey(), LAMPORTS);
        }
        // Opened and closed before it.
        pay(&keys[0], &payer.pubkey(), LAMPORTS);
        let opened = rpc.get_slot().unwrap();
        wait("full archive after the first accounts", &|| {
            agave_snapshots::paths::get_highest_full_snapshot_archive_slot(full_dir)
                .is_some_and(|slot| slot > opened + INCREMENTAL_SLOTS)
        });
        let base =
            agave_snapshots::paths::get_highest_full_snapshot_archive_slot(full_dir).unwrap();

        // After it.
        pay(&keys[1], &payer.pubkey(), LAMPORTS);
        pay(payer, &keys[2].pubkey(), LAMPORTS);
        pay(payer, &keys[5].pubkey(), LAMPORTS);
        let changed = rpc.get_slot().unwrap();
        assert!(changed < base + FULL_SLOTS - INCREMENTAL_SLOTS, "too slow");
        wait("incremental archive after the changes", &|| {
            pair_above(changed, Some(base)).is_some()
        });
        let (_, slot, full, incremental) = pair_above(changed, Some(base)).unwrap();
        wait("root after the archive", &|| {
            roots.lock().unwrap().contains_key(&(slot + 1))
        });

        let owners = {
            let roots = roots.lock().unwrap();
            let mut owners: Vec<_> = [base, slot]
                .iter()
                .flat_map(|at| roots[at].accounts.values().map(|(owner, ..)| *owner))
                .collect();
            owners.sort_unstable();
            owners.dedup();
            owners
        };
        println!("base {base} slot {slot}, {} owners", owners.len());
        let dir = tempfile::tempdir().unwrap();
        let fill = Fill {
            dir: dir.path().to_path_buf(),
            shred_version: cluster.entry_point_info.shred_version(),
            owners,
            roots: &roots,
        };
        // Nothing else either. In general a result can hold an account that
        // is closed (see `mev_snapshot_fill::collect`): if the archive has
        // the record of its close and an older one. The validator cleans the
        // older ones away before it makes an archive, unless an account scan
        // holds that back, as `read_root` can for the last few slots. No
        // account is closed that close to the base, and the incremental
        // archive has no older record of the one that is closed after it.
        let compare = |found: &Accounts, slot: u64| {
            let roots = roots.lock().unwrap();
            let truth = &roots[&slot].accounts;
            assert!(truth.len() > 100, "{}", truth.len());
            for (key, account) in truth {
                assert_eq!(
                    found.get(key),
                    Some(account),
                    "{} at slot {slot}",
                    Pubkey::new_from_array(*key)
                );
            }
            let extra: Vec<_> = found
                .iter()
                .filter(|(key, _)| !truth.contains_key(*key))
                .collect();
            assert!(extra.is_empty(), "at slot {slot}: {extra:?}");
            println!("slot {slot}: {} accounts", truth.len());
        };
        let has = |found: &Accounts, key: &Keypair| {
            found
                .get(&key.pubkey().to_bytes())
                .map(|(_, lamports, _)| *lamports)
        };

        // The full archive alone.
        let source = Source::Paths {
            full: Some(full.path().clone()),
            incremental: None,
        };
        let found = fill.run(source, base, None);
        compare(&found, base);
        assert_eq!(has(&found, &keys[0]), None);
        assert_eq!(has(&found, &keys[1]), Some(LAMPORTS));
        assert_eq!(has(&found, &keys[5]), None);

        // The pair: closed after the base is closed.
        let source = Source::Paths {
            full: Some(full.path().clone()),
            incremental: Some(incremental.path().clone()),
        };
        let found = fill.run(source, slot, None);
        compare(&found, slot);
        for (key, lamports) in [
            (&keys[0], None),
            (&keys[1], None),
            (&keys[2], Some(2 * LAMPORTS)),
            (&keys[3], Some(LAMPORTS)),
            (&keys[5], Some(LAMPORTS)),
        ] {
            assert_eq!(has(&found, key), lamports);
        }

        // The incremental one alone has all that differs from the base.
        let source = Source::Paths {
            full: None,
            incremental: Some(incremental.path().clone()),
        };
        let found = fill.run(source, slot, Some(base));
        let roots = roots.lock().unwrap();
        let mut differs = 0;
        for (key, account) in &roots[&slot].accounts {
            if roots[&base].accounts.get(key) != Some(account) {
                assert_eq!(found.get(key), Some(account));
                differs += 1;
            }
        }
        println!(
            "{differs} accounts differ from the base, {} read",
            found.len()
        );
        assert!(differs >= 3);
    });
}
