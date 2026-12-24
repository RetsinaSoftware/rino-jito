//! SIGTERM and SIGINT.
//!
//! Before a session exists there is nothing to say goodbye to, and the
//! process may be inside code that cannot be interrupted safely (a module's
//! `dlopen` constructors, `mev_abi_version`, a blocking handshake step), so
//! the handler ends the process at once with exit code 0. Once
//! [`enter_session`] has been called the handler only records the request;
//! the control thread sends Goodbye and enforces the shutdown deadline.

use std::sync::atomic::{AtomicBool, Ordering};

static IN_SESSION: AtomicBool = AtomicBool::new(false);
static TERMINATE: AtomicBool = AtomicBool::new(false);

extern "C" fn on_terminate(_signal: libc::c_int) {
    if !IN_SESSION.load(Ordering::SeqCst) {
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(0) };
    }
    TERMINATE.store(true, Ordering::SeqCst);
}

/// Installs the handler for SIGTERM and SIGINT.
pub fn install() -> std::io::Result<()> {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: an all-zero `sigaction` is a valid value; it is completed
        // below.
        let mut action: libc::sigaction = unsafe { core::mem::zeroed() };
        action.sa_sigaction = on_terminate as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        // SAFETY: `sa_mask` is a valid signal set to initialise.
        unsafe { libc::sigemptyset(&raw mut action.sa_mask) };
        // SAFETY: `action` is a valid disposition; the handler only touches
        // atomics and `_exit`.
        let rc = unsafe { libc::sigaction(signal, &raw const action, core::ptr::null_mut()) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// From now on a signal is a request for an orderly shutdown.
pub fn enter_session() {
    IN_SESSION.store(true, Ordering::SeqCst);
}

pub fn terminate_requested() -> bool {
    TERMINATE.load(Ordering::SeqCst)
}
