//! Runner confinement (design 28.4) of the real runner binary: what it has
//! given up by the time the first module code runs, that it does not start
//! when the kernel refuses that, `--module-sha256`, and the warning for a
//! validator under the runner's own user. Nothing here needs or tries any
//! privilege; the refusal of user id 0 is a unit test of `src/confine.rs`.
//!
//! The probe's constructor writes a file when it runs, so "no module code
//! ran" is the absence of that file, and not only of a log line.

use {
    super::terminate_cleanly,
    crate::harness::{
        EXIT_MODULE, EXIT_USAGE, Listener, Runner, RunnerArgs, TempDir, Validator, attach, probe_so,
    },
    std::{
        fs,
        os::unix::{ffi::OsStrExt, process::CommandExt},
        path::{Path, PathBuf},
    },
};

/// `mev_probe_module::LOADED_FILE_ENV` (that crate is never linked here).
const LOADED_FILE_ENV: &str = "MEV_PROBE_LOADED_FILE";

/// The probe from `module`, whose constructor reports to `loaded`.
fn probe(module: PathBuf, loaded: &Path, flags: &[&str]) -> RunnerArgs {
    let mut args = RunnerArgs::probe("park:100", &[])
        .with_env(LOADED_FILE_ENV, loaded.to_str().unwrap())
        .with_extra(flags);
    args.module = module;
    args
}

fn digest_of(path: &Path) -> String {
    let digest = solana_sha256_hasher::hash(&fs::read(path).unwrap());
    digest
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The runner exits with `code` and `why`, having neither run module code
/// nor connected.
fn refused(listener: &Listener, loaded: &Path, mut runner: Runner, code: i32, why: &str) {
    assert_eq!(runner.wait_exit(), code, "{why}");
    let lines = runner.lines();
    assert!(
        lines.iter().any(|line| line.contains(why)),
        "no {why:?} in {lines:#?}"
    );
    assert!(!loaded.exists(), "{why}: module code ran");
    assert!(!listener.connection_pending(), "{why}: connected");
}

/// `no_new_privs` is set before the module's first instruction, with and
/// without a digest, and a validator of the same user (this process) is
/// warned about once and attached.
#[test]
fn the_module_is_loaded_without_new_privileges_and_a_shared_user_is_warned_about() {
    let dir = TempDir::new("confine");
    let listener = Listener::bind(&dir);
    let validator = Validator::new();
    let own = fs::read_to_string("/proc/self/status").unwrap();
    if !own.lines().any(|line| line == "NoNewPrivs:\t0") {
        // Inherited, so the observation below would hold anyway;
        // `without_no_new_privs_nothing_is_loaded` still covers the call.
        eprintln!("NOT WITNESSED: this test process already has no_new_privs");
    }
    let module = probe_so();
    let pinned = format!("--module-sha256={}", digest_of(&module));
    for (generation, flags) in [(1, &[][..]), (2, &[pinned.as_str()])] {
        let loaded = dir.path().join(format!("loaded-{generation}"));
        let session = validator.session(generation);
        let args = probe(module.clone(), &loaded, flags);
        let (mut runner, mut peer) = attach(&listener, &validator, &session, &args, false);
        assert_eq!(
            fs::read_to_string(&loaded).unwrap(),
            "NoNewPrivs:\t1",
            "{flags:?}"
        );
        terminate_cleanly(&mut runner, &mut peer, generation);
        // SAFETY: plain system call.
        let uid = unsafe { libc::geteuid() };
        let warning = runner.line_starting("mev-runner: warning: ");
        assert!(
            warning.contains(&format!("this runner's user (uid {uid})")),
            "{warning}"
        );
        // Named by the path it was configured with, pinned or not.
        runner.line_starting(&format!("mev-runner: loaded module {}: ", module.display()));
    }
}

/// A seccomp filter that refuses `prctl(PR_SET_NO_NEW_PRIVS, ..)` with EPERM
/// and allows every other call. Not a security boundary: it looks at the
/// call number and the low half of the first argument only.
fn no_new_privs_refused() -> [libc::sock_filter; 6] {
    /// Offset of the first argument's low half in `struct seccomp_data`, on
    /// a little-endian target (`mev-api` requires one).
    const ARG0_LOW: u32 = 16;
    let instruction = |code: u32, jf: u8, k: u32| libc::sock_filter {
        code: u16::try_from(code).unwrap(),
        jt: 0,
        jf,
        k,
    };
    let load = |offset| instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, offset);
    // Equal: the next instruction, else `skip` more.
    let is = |skip, k| instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, skip, k);
    let ret = |k| instruction(libc::BPF_RET | libc::BPF_K, 0, k);
    [
        load(0),
        is(3, u32::try_from(libc::SYS_prctl).unwrap()),
        load(ARG0_LOW),
        is(1, u32::try_from(libc::PR_SET_NO_NEW_PRIVS).unwrap()),
        ret(libc::SECCOMP_RET_ERRNO | u32::try_from(libc::EPERM).unwrap()),
        ret(libc::SECCOMP_RET_ALLOW),
    ]
}

/// The runner does not start when the kernel refuses `no_new_privs`: exit
/// 64, the module not loaded, nothing connected. The child gets a system
/// call filter between `fork` and `exec`, which an unprivileged process may
/// install once it has set `no_new_privs` itself.
#[test]
fn without_no_new_privs_nothing_is_loaded() {
    let dir = TempDir::new("nnp");
    let listener = Listener::bind(&dir);
    let loaded = dir.path().join("loaded");
    let args = probe(probe_so(), &loaded, &[]);
    let mut command = Runner::command(&listener.path, &args);
    let mut program = no_new_privs_refused();
    let install = move || {
        let filter = libc::sock_fprog {
            len: program.len() as libc::c_ushort,
            filter: program.as_mut_ptr(),
        };
        let (one, zero): (libc::c_ulong, libc::c_ulong) = (1, 0);
        let mode = libc::c_ulong::from(libc::SECCOMP_MODE_FILTER);
        // SAFETY: integer arguments, then a filter over `program`; both live
        // during the call, and the kernel copies the program.
        let refused = unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) != 0
                || libc::prctl(libc::PR_SET_SECCOMP, mode, &raw const filter) != 0
        };
        if refused {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    // SAFETY: `install` makes two system calls and allocates nothing, so it
    // may run in the child of a process with other threads.
    unsafe { command.pre_exec(install) };
    let runner = Runner::spawn_command(command);
    refused(
        &listener,
        &loaded,
        runner,
        EXIT_USAGE,
        "cannot set no_new_privs",
    );
}

/// A digest of another file, a malformed or repeated one, and paths that are
/// not regular files are refused before any module code and any connection.
/// The FIFO has no writer: opening it must not wait for one.
#[test]
fn a_module_that_does_not_match_its_digest_is_never_loaded() {
    let dir = TempDir::new("sha256");
    let listener = Listener::bind(&dir);
    let loaded = dir.path().join("loaded");
    let module = probe_so();
    let digest = digest_of(&module);

    // One byte more than what was reviewed.
    let changed = dir.path().join("changed.so");
    let mut bytes = fs::read(&module).unwrap();
    bytes.push(0);
    fs::write(&changed, bytes).unwrap();
    let fifo = dir.path().join("fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `name` is NUL-terminated.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

    let pinned = format!("--module-sha256={digest}");
    for (path, why) in [
        (changed, "--module-sha256 is "),
        (fifo, "is not a regular file"),
        (dir.path().to_path_buf(), "is not a regular file"),
        (dir.path().join("missing.so"), "module load failed: open "),
    ] {
        let runner = Runner::spawn(&listener.path, &probe(path, &loaded, &[&pinned]));
        refused(&listener, &loaded, runner, EXIT_MODULE, why);
    }

    let short = format!("--module-sha256={}", &digest[..63]);
    for (flags, why) in [
        (&[short.as_str()][..], "expected 64 hexadecimal digits"),
        (&[&pinned, &pinned], "given more than once"),
    ] {
        let runner = Runner::spawn(&listener.path, &probe(module.clone(), &loaded, flags));
        refused(&listener, &loaded, runner, EXIT_USAGE, why);
    }
}
