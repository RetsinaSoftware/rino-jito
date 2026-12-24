//! More tests of the tool of part D. Changed since: the requests
//! written by hand have a number.
#![allow(clippy::arithmetic_side_effects)]
mod common;
use {
    common::{Chain, account},
    mev_pool_cache::{
        fill::*,
        intake::{Intake, Step},
    },
    mev_snapshot_fill::{archive::Archive, collect::*, pace::Pace},
    solana_account::ReadableAccount,
    solana_pubkey::Pubkey,
    std::{
        collections::{HashMap, HashSet},
        fs,
        io::{Read, Write},
        path::{Path, PathBuf},
        process::Command,
        thread::sleep,
        time::Duration,
    },
};
type Tar = Vec<(tar::Header, Vec<u8>)>;
fn entries(path: &Path) -> Tar {
    let raw = zstd::stream::decode_all(fs::File::open(path).unwrap()).unwrap();
    tar::Archive::new(&raw[..])
        .entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let mut d = Vec::new();
            e.read_to_end(&mut d).unwrap();
            (e.header().clone(), d)
        })
        .collect()
}
fn pack(list: &Tar, to: &Path) {
    let mut t = tar::Builder::new(Vec::new());
    for (h, d) in list {
        let mut h = h.clone();
        h.set_size(d.len() as u64);
        h.set_cksum();
        t.append(&h, &d[..]).unwrap();
    }
    fs::write(
        to,
        zstd::bulk::compress(&t.into_inner().unwrap(), 1).unwrap(),
    )
    .unwrap();
}
fn is_storage(h: &tar::Header) -> bool {
    h.path().unwrap().to_str().unwrap().starts_with("accounts/") && !h.entry_type().is_dir()
}

#[test]
fn no_order_of_records_loses_a_live_account() {
    let mut c = Chain::zstd();
    for _ in 0..6 {
        c.next(&[(
            Pubkey::new_unique(),
            account(&Pubkey::new_unique(), 1, b"x"),
        )]);
    }
    let fp = c.full();
    for _ in 0..6 {
        c.next(&[(
            Pubkey::new_unique(),
            account(&Pubkey::new_unique(), 1, b"x"),
        )]);
    }
    let ip = c.incremental(6);
    let (fe, ie) = (entries(&fp), entries(&ip));
    let dir = c.dir.path().join("w");
    fs::create_dir(&dir).unwrap();
    let (fo, io) = (
        dir.join(fp.file_name().unwrap()),
        dir.join(ip.file_name().unwrap()),
    );
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut rnd = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 11) % n
    };
    let owners = [[1u8; 32], [2; 32], [3; 32]];
    let wanted = Wanted {
        filter: Filter {
            terms: vec![
                Term::owner(owners[0]),
                Term {
                    owner: owners[1],
                    data_len: Some((4, 9)),
                    bytes_at: vec![(1, vec![1])],
                },
            ],
        },
        keys: HashSet::new(),
    };
    let (mut live, mut extra, mut runs) = (0, 0, 0);
    for _ in 0..4000 {
        let mut newest: HashMap<[u8; 32], (bool, Vec<u8>, u64)> = HashMap::new();
        let mut make = |from: u64, base: &Tar, out: &Path| {
            let template = base.iter().find(|(h, _)| is_storage(h)).unwrap().0.clone();
            let mut st: Tar = Vec::new();
            for slot in from..from + 6 {
                if slot != from && rnd(4) == 0 {
                    continue;
                }
                let mut b = Vec::new();
                for _ in 0..1 + rnd(5) {
                    let key = [10 + rnd(7) as u8; 32];
                    let lam = u64::from(rnd(4) != 0);
                    let o = if lam == 0 {
                        [0; 32]
                    } else {
                        owners[rnd(3) as usize]
                    };
                    let len = if lam == 0 { 0 } else { rnd(12) as usize };
                    let data: Vec<u8> = (0..len).map(|_| rnd(2) as u8).collect();
                    let mut r = vec![0; 136];
                    r[8..16].copy_from_slice(&(len as u64).to_le_bytes());
                    r[16..48].copy_from_slice(&key);
                    r[48..56].copy_from_slice(&lam.to_le_bytes());
                    r[64..96].copy_from_slice(&o);
                    r.extend(&data);
                    while !r.len().is_multiple_of(8) {
                        r.push(0);
                    }
                    b.extend(r);
                    let pass = lam != 0
                        && (o == owners[0]
                            || (o == owners[1] && (4..=9).contains(&len) && data[1] == 1));
                    newest.insert(key, (pass, data, slot)); // slots and offsets go up here
                }
                let mut h = template.clone();
                h.set_path(format!("accounts/{slot}.{slot}")).unwrap();
                st.push((h, b));
            }
            for i in (1..st.len()).rev() {
                st.swap(i, rnd(i as u64 + 1) as usize);
            }
            let mut all: Tar = base
                .iter()
                .filter(|(h, _)| !is_storage(h))
                .cloned()
                .collect();
            all.extend(st);
            pack(&all, out);
        };
        make(1, &fe, &fo);
        make(7, &ie, &io);
        let a = Archives::new(
            Some(Archive::open(&fo).unwrap()),
            Some(Archive::open(&io).unwrap()),
        )
        .unwrap();
        let got = collect(&a, &wanted, &Options::default(), &mut Pace::new(None)).unwrap();
        for (k, (pass, data, slot)) in &newest {
            if *pass {
                live += 1;
                let g = got.accounts.get(k).expect("a live account is missing");
                assert_eq!((&g.data, g.slot), (data, *slot));
            } else if got.accounts.contains_key(k) {
                extra += 1;
            }
        }
        runs += 1;
    }
    println!("runs {runs} live {live} all found; extra dead {extra}");
}

fn tool(dir: &Path, args: &[&Path], flag: &[&str]) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_mev-snapshot-fill"));
    c.arg("--dir").arg(dir);
    for (a, f) in args.iter().zip(flag) {
        c.arg(f).arg(a);
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

/// The module refuses a result; the right archive is there; does the tool
/// ever make another?
#[test]
fn a_refused_result_is_made_again() {
    let owner = Pubkey::new_unique();
    let mut good = Chain::zstd();
    let mut bad = Chain::zstd();
    for _ in 0..3 {
        good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"good"))]);
        bad.next(&[(Pubkey::new_unique(), account(&owner, 1, b"bad"))]);
    }
    let (g, b) = (good.full(), bad.full());
    let dir = good.dir.path().join("fill");
    fs::create_dir(&dir).unwrap();
    let mut i = Intake::start(
        &dir,
        Filter {
            terms: vec![Term::owner(owner.to_bytes())],
        },
        7,
        Duration::from_millis(5),
    )
    .unwrap();
    let sysvar = good
        .bank
        .get_account(&Pubkey::new_from_array(SLOT_HASHES))
        .unwrap();
    assert!(i.on_slot_hashes(3, sysvar.data()));
    i.need(3, None);
    let mut log = Vec::new();
    let mut turn = |i: &mut Intake, n| {
        for _ in 0..n {
            match i.poll(4) {
                Step::Log(l) => {
                    println!("module: {l}");
                    log.push(l)
                }
                Step::Stored { .. } => log.push("stored".into()),
                _ => {}
            }
            sleep(Duration::from_millis(2));
        }
    };
    turn(&mut i, 50);
    println!("{:?}", tool(&dir, &[&b], &["--full"]));
    turn(&mut i, 200);
    println!("{:?}", tool(&dir, &[&g], &["--full"]));
    turn(&mut i, 400);
    assert!(i.stored().is_some(), "the fill stands still");
}

/// A result whose body is damaged afterwards.
#[test]
fn a_damaged_result_is_made_again() {
    let owner = Pubkey::new_unique();
    let mut good = Chain::zstd();
    good.next(&[(Pubkey::new_unique(), account(&owner, 1, b"good"))]);
    let g = good.full();
    let dir = good.dir.path().join("fill");
    fs::create_dir(&dir).unwrap();
    write_request(
        &dir.join(REQUEST_NAME),
        &Request {
            number: 1,
            refused: None,
            shred_version: 7,
            least_slot: 1,
            has_through: None,
            filter: Filter {
                terms: vec![Term::owner(owner.to_bytes())],
            },
        },
    )
    .unwrap();
    assert_eq!(tool(&dir, &[&g], &["--full"]).0, 0);
    let r = dir.join(RESULT_NAME);
    let mut bytes = fs::read(&r).unwrap();
    let n = bytes.len();
    bytes[n - 20] ^= 1;
    fs::write(&r, &bytes).unwrap();
    println!("{:?}", tool(&dir, &[&g], &["--full"]));
    assert_ne!(fs::read(&r).unwrap(), bytes);
}

#[test]
fn a_base_of_another_ledger_is_refused() {
    let owner = Pubkey::new_unique();
    let k = Pubkey::new_unique();
    let mut a = Chain::zstd();
    let mut b = Chain::zstd();
    a.next(&[(k, account(&owner, 1, b"a"))]);
    b.next(&[]);
    let foreign: PathBuf = b.full();
    a.full();
    a.next(&[(Pubkey::new_unique(), account(&owner, 1, b"later"))]);
    let inc = a.incremental(1);
    let ar = Archives::new(
        Some(Archive::open(&foreign).unwrap()),
        Some(Archive::open(&inc).unwrap()),
    )
    .unwrap();
    let w = Wanted {
        filter: Filter {
            terms: vec![Term::owner(owner.to_bytes())],
        },
        keys: HashSet::new(),
    };
    let got = collect(&ar, &w, &Options::default(), &mut Pace::new(None));
    if let Ok(got) = &got {
        println!(
            "taken; genesis times {:?}; live account there: {}",
            got.scanned
                .iter()
                .map(|s| s.bank.genesis_creation_time)
                .collect::<Vec<_>>(),
            got.accounts.contains_key(&k.to_bytes())
        );
    }
    assert!(got.is_err());
}

#[test]
fn a_long_name_stays_within_the_stated_memory() {
    let dir = tempfile::TempDir::new().unwrap();
    let p = dir
        .path()
        .join(format!("snapshot-5-{}.tar.zst", Pubkey::new_unique()));
    let len: u64 = 3 << 30;
    let mut z = zstd::Encoder::new(fs::File::create(&p).unwrap(), 1).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::GNULongName);
    h.set_path("././@LongLink").unwrap();
    h.set_size(len);
    h.set_cksum();
    z.write_all(h.as_bytes()).unwrap();
    let block = vec![0u8; 1 << 20];
    for _ in 0..len >> 20 {
        z.write_all(&block).unwrap();
    }
    z.finish().unwrap();
    println!("file {} bytes", fs::metadata(&p).unwrap().len());
    write_request(
        &dir.path().join(REQUEST_NAME),
        &Request {
            number: 1,
            refused: None,
            shred_version: 7,
            least_slot: 1,
            has_through: None,
            filter: Filter {
                terms: vec![Term::owner([1; 32])],
            },
        },
    )
    .unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_mev-snapshot-fill"))
        .arg("--dir")
        .arg(dir.path())
        .arg("--full")
        .arg(&p)
        .arg("--max-bytes")
        .arg("1000000")
        .output()
        .unwrap();
    println!("{:?} {}", o.status, String::from_utf8_lossy(&o.stderr));
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, &mut u) };
    println!("peak of the tool {} MiB", u.ru_maxrss >> 10);
    assert!(u.ru_maxrss >> 10 < 512);
}
