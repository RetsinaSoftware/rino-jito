//! The control socket and the `mevSession` thread (design 3.3, 3.4, 5.5,
//! 15.1).

mod conn;
mod server;
mod socket;

use {
    crate::{config::HostError, host::Host, teardown::RetireLists},
    std::{
        sync::{
            Arc,
            mpsc::{SyncSender, sync_channel},
        },
        thread::JoinHandle,
    },
};

/// Binds the control socket and spawns the session thread, which waits to be
/// told to go on the returned sender and exits if that is dropped instead.
/// Everything the thread keeps for its lifetime (the retire lists, a place in
/// the host's join list) is allocated before the socket is bound. On any
/// failure, the spawn's included, nothing is left running: the listener's
/// drop removes the path again, and the start may be retried.
pub(crate) fn spawn(host: Arc<Host>) -> Result<(JoinHandle<()>, SyncSender<()>), HostError> {
    let config = host.config();
    let own_uid = nix::unistd::geteuid().as_raw();
    let runner_uid = config.runner_uid.unwrap_or(own_uid);
    let mode = config
        .socket_mode
        .unwrap_or(if runner_uid == own_uid { 0o600 } else { 0o666 });
    let lists = RetireLists::new()?;
    host.reserve_thread_slot()?;
    let listener = socket::ControlListener::bind(&config.socket_path, mode)?;
    let thread_host = Arc::clone(&host);
    let (go, proceed) = sync_channel::<()>(1);
    let handle = host.spawn_thread("mevSession", move || {
        if proceed.recv().is_ok() {
            server::run(thread_host, listener, runner_uid, lists);
        }
    })?;
    Ok((handle, go))
}
