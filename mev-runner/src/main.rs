//! `mev-runner`: hosts one out-of-process MEV module for one validator
//! (design 3, 4, 7, 15).
//!
//! ```text
//! mev-runner --socket <path> --module <lib.so> [--module-sha256 <hex>]
//!            [--set k=v]... [--cpu N] [--idle spin|park:<us>[,after:<us>]]
//!            [--stats-secs N] [--max-feed-rings N] [--max-region-bytes N]
//! ```
//!
//! Exit codes: 0 SIGTERM/SIGINT (Goodbye sent) or `--help`, 2 detach (also
//! EOF, replacement, Reject 2-5, connect failure, an unresponsive
//! validator), 3 protocol or version mismatch (also a Welcome beyond the
//! local layout limits), 4 module load failure (also a module ABI version of
//! another major or a newer minor, or a file that `--module-sha256` does not
//! match, before connecting) or `mev_create` returning NULL, 64 command-line
//! error, or a process the runner refuses to be (a user id of 0,
//! `no_new_privs` refused by the kernel).
//!
//! Confinement (design 28.4, [`confine`]): the user ids are checked and
//! `no_new_privs` is set before anything else but the command line, so
//! before the module's first instruction. A validator under the runner's
//! own user gets a warning and is attached all the same.
//!
//! The module is loaded once, before connecting, and never unloaded. A new
//! module or configuration takes a new process; there is no reload.

mod config;
mod confine;
mod cpu;
mod exit;
mod feed;
mod frame;
mod handshake;
mod host;
mod module;
mod rinit;
mod session;
mod shared;
mod signals;
mod socket;
mod stats;
mod supervisor;

use {config::Parsed, exit::Exit, socket::Socket, std::process::ExitCode};

fn main() -> ExitCode {
    ExitCode::from(run().code())
}

fn run() -> Exit {
    let settings = match config::parse(std::env::args_os().skip(1)) {
        Ok(Parsed::Run(settings)) => settings,
        Ok(Parsed::Help) => {
            println!("{}", config::usage());
            return Exit::Clean;
        }
        Err(error) => {
            eprintln!("mev-runner: {error}\n{}", config::usage());
            return Exit::Usage;
        }
    };
    // Before any thread exists and any module code runs; never continue
    // without it.
    let own_uid = match confine::enter() {
        Ok(uid) => uid,
        Err(error) => {
            eprintln!("mev-runner: {error}");
            return Exit::Usage;
        }
    };
    // The local layout limits (design 17.7) are fixed for the process by the
    // first install or the first read. Install them before anything else,
    // in particular before a Welcome is validated. A failure can only mean
    // that something read them first: never continue on other values.
    let limits = settings.layout_limits;
    if limits.install().is_err() {
        eprintln!(
            "mev-runner: cannot install the layout limits {limits:?}: the limits of this process \
             were already fixed"
        );
        return Exit::Usage;
    }
    eprintln!(
        "mev-runner: layout limits: at most {} feed rings, {} bytes per region",
        limits.max_feed_rings, limits.max_region_bytes
    );
    // Until a session exists, SIGTERM/SIGINT end the process at once (0).
    if let Err(error) = signals::install() {
        eprintln!("mev-runner: installing signal handlers: {error}");
        return Exit::Usage;
    }
    if let Some(cpu) = settings.cpu {
        match cpu::allowed(cpu) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("mev-runner: --cpu {cpu} is not in this process's allowed CPU set");
                return Exit::Usage;
            }
            Err(error) => {
                eprintln!("mev-runner: --cpu {cpu}: {error}");
                return Exit::Usage;
            }
        }
    }
    // Load before connecting: a broken module costs no attach.
    // An incompatible ABI version is refused here, with both versions named.
    let module = match module::load(&settings.module, settings.module_sha256.as_ref()) {
        Ok(module) => module,
        Err(error) => {
            eprintln!("mev-runner: module load failed: {error}");
            return Exit::Module;
        }
    };
    eprintln!("{}", module::describe(&settings.module, &module));
    let socket = match Socket::connect(&settings.socket) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("mev-runner: connect {}: {error}", settings.socket.display());
            return Exit::Detached;
        }
    };
    if let Some(warning) = confine::shared_uid_warning(socket.peer_uid(), own_uid) {
        eprintln!("mev-runner: {warning}");
    }
    let attached = match handshake::handshake(&socket) {
        Ok(attached) => attached,
        Err(exit) => return exit,
    };
    // From here on the control thread owns SIGTERM: Goodbye, then a bounded
    // shutdown.
    signals::enter_session();
    session::run(&settings, module, socket, attached)
}
