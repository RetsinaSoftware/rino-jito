//! Compiles the standalone C11 example (`docs/mev/examples/minimal_module.c`)
//! against `mev-api/include/mev_module.h` alone (zero Rust dependency) and
//! runs the resulting `.so` inside the real `mev-runner` binary.

use {
    crate::{
        harness::{
            EXIT_MODULE, Listener, POOL_A, RunnerArgs, TempDir, Validator, attach, connect,
            runner_cpu,
        },
        records, terminate_cleanly, wait_drained,
    },
    mev_api::{
        control::Frame,
        layout::{RING_EVENTS, RING_STATUS},
        wire::{
            KIND_BANK_EVENT, KIND_BANK_STATUS, KIND_SUBSCRIPTION_ACTIVE, KIND_TX_COMMIT,
            SUB_FULL_WRITE_SET,
        },
    },
    std::{
        fs,
        path::{Path, PathBuf},
        process::Command,
    },
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn compile_c_example(out_dir: &Path) -> (PathBuf, String) {
    let root = repo_root();
    let include_dir = root.join("mev-api").join("include");
    let source = root
        .join("docs")
        .join("mev")
        .join("examples")
        .join("minimal_module.c");
    assert!(source.is_file(), "missing C example: {}", source.display());

    let output_so = out_dir.join("libmev_minimal_c_example.so");
    let cc = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
    let output = Command::new(&cc)
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            "-shared",
            "-fPIC",
        ])
        .arg("-I")
        .arg(&include_dir)
        .arg(&source)
        .arg("-o")
        .arg(&output_so)
        .output()
        .unwrap_or_else(|err| panic!("failed to invoke C compiler {cc:?}: {err}"));

    assert!(
        output.status.success(),
        "C example compile failed ({}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let bytes = fs::read(&output_so).expect("read compiled C module");
    let sha256 = hex::encode(solana_sha256_hasher::hash(&bytes).to_bytes());
    (output_so, sha256)
}

#[test]
fn c_example_compiles_with_header_only_and_runs_in_runner() {
    let dir = TempDir::new("c-ex");
    let (module_so, sha256) = compile_c_example(dir.path());
    let listener = Listener::bind(&dir);
    let mut validator = Validator::new();
    let mut session = validator.session(1);

    let args = RunnerArgs {
        module: module_so,
        idle: "park:100".to_string(),
        sets: vec!["sub_version=7".to_string(), "full_write_set=1".to_string()],
        stats_secs: 0,
        cpu: Some(runner_cpu()),
        extra: vec!["--module-sha256".to_string(), sha256],
        env: Vec::new(),
    };

    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);

    runner.wait_for_line("module startup log", |line| {
        line.contains("c-minimal-example: started gen=1 feed=1.0") && line.contains("sub_version=7")
    });

    validator.activate(&session);

    let sub_frame = peer.read_frame();
    let Ok(Frame::Subscribe(subscribe)) = Frame::parse(&sub_frame) else {
        panic!("expected Subscribe frame, got {sub_frame:?}");
    };
    assert_eq!(subscribe.generation, 1);
    assert_eq!(subscribe.body.header.sub_version, 7);
    assert_eq!(
        subscribe.body.header.flags & SUB_FULL_WRITE_SET,
        SUB_FULL_WRITE_SET
    );
    assert_eq!(subscribe.body.header.max_account_bytes, u32::MAX);
    assert!(subscribe.body.owner_programs.is_empty());
    assert!(subscribe.body.accounts.is_empty());

    assert_eq!(peer.module_infos.len(), 1);
    let Ok(Frame::ModuleInfo(info)) = Frame::parse(&peer.module_infos[0]) else {
        panic!("expected ModuleInfo frame");
    };
    assert_eq!(info.name_bytes(), Some(b"c-minimal-example".as_slice()));
    assert_eq!(info.version_bytes(), Some(b"1.0.0".as_slice()));

    // Known v1.0 records.
    validator.put(
        &mut session,
        RING_EVENTS,
        KIND_SUBSCRIPTION_ACTIVE,
        &records::subscription_active(7),
    );
    validator.put(
        &mut session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    validator.put(
        &mut session,
        RING_EVENTS,
        KIND_BANK_EVENT,
        &records::bank_created(),
    );
    validator.put(
        &mut session,
        POOL_A,
        KIND_TX_COMMIT,
        &records::tx_commit(10),
    );

    // Forward-compatibility checks:
    // 1) A known record with 16 trailing bytes appended (newer feed minor).
    let mut extended_status = records::bank_status();
    extended_status.extend_from_slice(&[0x5Au8; 16]);
    validator.put(
        &mut session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &extended_status,
    );
    // 2) An unknown record kind with arbitrary bytes (newer feed minor).
    validator.put(&mut session, POOL_A, 999, &[0xABu8; 16]);

    wait_drained(&mut runner, &validator, &session);

    runner.wait_for_line("subscription activation log", |line| {
        line.contains("c-minimal-example: subscription_active sub_version=7")
    });
    runner.wait_for_line("caught-up stats log", |line| {
        line.contains("c-minimal-example: stats ")
            && line.contains(" tx=1 ")
            && line.contains(" status=2 ")
            && line.contains(" events=1 ")
            && line.contains(" unknown=1 ")
            && line.contains(" trailing=1 ")
            && line.contains(" parse_errors=0")
    });

    terminate_cleanly(&mut runner, &mut peer, 1);

    let destroy_line = runner.line_starting("c-minimal-example: destroy ");
    assert!(
        destroy_line
            .contains("tx=1 status=2 events=1 sub_active=1 unknown=1 trailing=1 parse_errors=0"),
        "{destroy_line}"
    );
    let stats = runner.line_starting("mev-runner stats:");
    assert!(
        stats.ends_with(r#" module_name="c-minimal-example" module_version="1.0.0""#),
        "{stats}"
    );
}

#[test]
fn c_example_rejects_unknown_config_key_and_exits_four() {
    let dir = TempDir::new("c-cfg");
    let (module_so, sha256) = compile_c_example(dir.path());
    let listener = Listener::bind(&dir);
    let validator = Validator::new();
    let session = validator.session(1);

    let args = RunnerArgs {
        module: module_so,
        idle: "park:100".to_string(),
        sets: vec!["unknown_key=1".to_string()],
        stats_secs: 0,
        cpu: Some(runner_cpu()),
        extra: vec!["--module-sha256".to_string(), sha256],
        env: Vec::new(),
    };

    let (mut runner, peer) = connect(&listener, &args);
    peer.send_welcome(&validator, &session, false);
    assert_eq!(runner.wait_exit(), EXIT_MODULE);
    assert!(
        runner
            .lines()
            .iter()
            .any(|line| line.contains("mev_create returned NULL"))
    );
}

#[test]
fn abi_1_0_c_module_loads_and_runs_unchanged_on_abi_1_1_runner() {
    const ABI_1_0_SRC: &str = r#"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct MevHostV1_0 {
    uint32_t abi_version;
    uint32_t size;
    uint32_t feed_version;
    uint32_t shred_version;
    void* ctx;
    int32_t (*inject)(void* ctx, const uint8_t* req, size_t len);
    int32_t (*subscribe)(void* ctx, const uint8_t* sub, size_t len);
    int32_t (*query)(void* ctx, uint16_t kind, const uint8_t* req, size_t len);
    void (*log)(void* ctx, uint32_t level, const uint8_t* msg, size_t len);
    uint64_t (*now_ns)(void* ctx);
    uint64_t generation;
    uint8_t identity[32];
} MevHostV1_0;

_Static_assert(sizeof(MevHostV1_0) == 104, "ABI 1.0 MevHost size");

typedef struct Instance {
    MevHostV1_0 host;
    uint64_t records;
} Instance;

uint32_t mev_abi_version(void) { return 0x00010000u; }

void* mev_create(const MevHostV1_0* host, const uint8_t* cfg, size_t cfg_len) {
    Instance* inst;
    char line[128];
    (void)cfg;
    (void)cfg_len;
    if (host == NULL) return NULL;
    if (((host->abi_version >> 16) & 0xFFFFu) != 1u || host->size < sizeof(MevHostV1_0)) {
        return NULL;
    }
    inst = (Instance*)calloc(1u, sizeof(*inst));
    if (inst == NULL) return NULL;
    inst->host = *host;
    (void)snprintf(line, sizeof(line), "c-v1.0: created runner_abi=%x host_size=%u gen=%llu",
                   (unsigned)host->abi_version, (unsigned)host->size,
                   (unsigned long long)host->generation);
    inst->host.log(inst->host.ctx, 0u, (const uint8_t*)line, strlen(line));
    return inst;
}

void mev_on_record(void* m, uint16_t kind, uint16_t flags, uint64_t seq,
                   uint32_t ring_id, const uint8_t* payload, size_t len) {
    Instance* inst = (Instance*)m;
    char line[128];
    (void)flags;
    (void)seq;
    (void)ring_id;
    (void)payload;
    (void)len;
    if (inst == NULL) return;
    if (kind != 12u) {
        inst->records++;
        (void)snprintf(line, sizeof(line), "c-v1.0: record kind=%u total=%llu",
                       (unsigned)kind, (unsigned long long)inst->records);
        inst->host.log(inst->host.ctx, 0u, (const uint8_t*)line, strlen(line));
    }
}

void mev_destroy(void* m) {
    Instance* inst = (Instance*)m;
    if (inst == NULL) return;
    fprintf(stderr, "c-v1.0: destroyed total=%llu\n", (unsigned long long)inst->records);
    fflush(stderr);
    free(inst);
}
"#;

    let dir = TempDir::new("c-v10");
    let src_path = dir.path().join("abi_v1_0_module.c");
    let so_path = dir.path().join("libmev_abi_v1_0.so");
    fs::write(&src_path, ABI_1_0_SRC).expect("write ABI 1.0 C source");

    let cc = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
    let output = Command::new(&cc)
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            "-shared",
            "-fPIC",
        ])
        .arg(&src_path)
        .arg("-o")
        .arg(&so_path)
        .output()
        .expect("compile ABI 1.0 C module");
    assert!(
        output.status.success(),
        "ABI 1.0 C compile failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let listener = Listener::bind(&dir);
    let mut validator = Validator::new();
    let mut session = validator.session(1);
    let args = RunnerArgs {
        module: so_path,
        idle: "park:100".to_string(),
        sets: Vec::new(),
        stats_secs: 0,
        cpu: Some(runner_cpu()),
        extra: Vec::new(),
        env: Vec::new(),
    };

    let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
    runner.wait_for_line("ABI 1.0 load line", |line| {
        line.contains("module ABI 1.0, runner ABI 1.2")
    });
    runner.wait_for_line("ABI 1.0 create log", |line| {
        line.contains("c-v1.0: created runner_abi=10002 host_size=120 gen=1")
    });
    validator.activate(&session);
    validator.put(
        &mut session,
        RING_STATUS,
        KIND_BANK_STATUS,
        &records::bank_status(),
    );
    wait_drained(&mut runner, &validator, &session);
    runner.wait_for_line("ABI 1.0 record callback", |line| {
        line.contains("c-v1.0: record kind=3")
    });
    terminate_cleanly(&mut runner, &mut peer, 1);
    assert!(
        runner
            .lines()
            .iter()
            .any(|line| line.contains("c-v1.0: destroyed total="))
    );
}
