//! One attached session, from a validated Welcome to the exit code.
//!
//! Order (design 3.3, 4.6, 15.6):
//! 1. `RunnerRegions::attach` verifies V and R (sizes, seals, layout, magic)
//!    and maps them; a duplicate of the R descriptor is taken before, for
//!    step 2 only.
//! 2. Before readiness: the RControl words WP1 exposes (`runner_ready` 0,
//!    `feed_parked` 0, `heartbeat` 0) through its handles, `inject_wake_seq`
//!    and all K + 1 tail slots through the verified prefix mapping
//!    ([`crate::rinit`]). V is never written.
//! 3. Every ring `0..=K` is taken (plus the query-request ring producer, and
//!    the inject ring producer when `Welcome.capabilities` advertises
//!    `WELCOME_CAP_INJECT`).
//! 4. The host table is leaked (with `MEV_ABI_VERSION` 1.1, `size = 112`, and
//!    `MEV_HOST_CAP_INJECT` set iff `welcome.inject_enabled()`), the control
//!    thread starts (it owns the socket and SIGTERM from here on), and the
//!    startup `GetBanks` is issued.
//! 5. `mev_create` on this (unpinned) thread; NULL closes the table and
//!    exits 4. Then the thread pins itself, reads the aggregate drop
//!    counters as the loss baseline immediately before it announces
//!    readiness ([`Feed::start`]), and becomes the feed thread.
//! 6. At the end: the stop is recorded (first code wins, starting the
//!    control thread's grace period), `HostTable::close` returns, and only
//!    then `mev_destroy`. Nothing is unmapped before that; the library is
//!    never unloaded.

use {
    crate::{
        config::Settings,
        cpu,
        exit::Exit,
        feed::Feed,
        handshake::Attached,
        host::{self, Backend},
        module::Module,
        rinit,
        shared::Shared,
        socket::Socket,
        supervisor,
    },
    mev_api::{
        abi::{DottedVersion, HostTable, MEV_HOST_CAP_GATE, MEV_HOST_CAP_INJECT, mev_version},
        access::{Store32, Store64},
        control::PROTOCOL_MAJOR,
        shm::{RunnerRegions, ShmError},
    },
    std::os::fd::AsFd,
};

fn resource_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::ENOMEM | libc::EMFILE | libc::ENFILE | libc::EAGAIN
    )
}

/// A limit of this host ends the attempt like a detach (2); anything the
/// peer sent that does not verify is a protocol error (3).
fn shm_exit(error: ShmError) -> Exit {
    match error {
        ShmError::Os { errno, .. } if resource_errno(errno) => Exit::Detached,
        ShmError::AddressSpace | ShmError::Alloc => Exit::Detached,
        _ => Exit::Protocol,
    }
}

pub fn run(settings: &Settings, module: Module, socket: Socket, attached: Attached) -> Exit {
    let Attached { welcome, v, r } = attached;
    let generation = welcome.generation;

    // 1. Verify and map. The duplicate is used only after `attach` passed.
    let r_prefix = match r.try_clone() {
        Ok(fd) => fd,
        Err(error) => {
            eprintln!("mev-runner: dup of R: {error}");
            return Exit::Detached;
        }
    };
    let regions =
        match RunnerRegions::attach(v, r, &welcome.layout(), &welcome.limits(), generation) {
            Ok(regions) => regions,
            Err(error) => {
                eprintln!("mev-runner: V/R refused: {error:?}");
                return shm_exit(error);
            }
        };
    let control = match regions.control() {
        Ok(control) => control,
        Err(error) => {
            eprintln!("mev-runner: control words: {error:?}");
            return shm_exit(error);
        }
    };

    // 2. Explicit initialisation of every runner-written word, before ready.
    control.runner_ready.store_seq_cst(0);
    control.feed_parked.store_seq_cst(0);
    control.heartbeat.store_seq_cst(0);
    if let Err(error) = rinit::zero_unexposed(r_prefix.as_fd(), regions.layout()) {
        eprintln!("mev-runner: R initialisation: {error}");
        return if error.is_resource() {
            Exit::Detached
        } else {
            Exit::Protocol
        };
    }
    drop(r_prefix);

    // 3. Rings and loss baselines.
    let k = regions.layout().query_rsp_ring_id();
    let mut rings = Vec::new();
    for ring_id in 0..=k {
        match regions.take_ring(ring_id) {
            Ok(ring) => rings.push(Some(ring)),
            Err(ShmError::NoRecordFits { max_record_bytes }) => {
                eprintln!(
                    "mev-runner: ring {ring_id} carries no record (budget {max_record_bytes}); \
                     not polled"
                );
                rings.push(None);
            }
            Err(error) => {
                eprintln!("mev-runner: ring {ring_id}: {error:?}");
                return shm_exit(error);
            }
        }
    }

    let query_requests = match regions.take_query_req_producer() {
        Ok(producer) => producer,
        Err(error) => {
            eprintln!("mev-runner: query-request ring: {error:?}");
            return shm_exit(error);
        }
    };
    let inject_open = if welcome.inject_enabled() {
        let producer = match regions.take_inject_producer() {
            Ok(producer) => producer,
            Err(error) => {
                eprintln!("mev-runner: inject ring: {error:?}");
                return shm_exit(error);
            }
        };
        let inject_control = match regions.control() {
            Ok(control) => control,
            Err(error) => {
                eprintln!("mev-runner: inject control words: {error:?}");
                return shm_exit(error);
            }
        };
        Some((
            producer,
            inject_control.inject_parked,
            inject_control.inject_wake,
        ))
    } else {
        None
    };

    // 4. Host table, control thread, startup GetBanks.
    let shared: &'static Shared = Box::leak(Box::new(Shared::new(generation)));
    shared.query.open(query_requests);
    if let Some((producer, inject_parked, inject_wake)) = inject_open {
        shared
            .inject
            .open(producer, inject_parked, inject_wake, welcome.gate_enabled());
    }
    let mut host_capabilities = 0u64;
    if welcome.inject_enabled() {
        host_capabilities |= MEV_HOST_CAP_INJECT;
        if welcome.gate_enabled() {
            host_capabilities |= MEV_HOST_CAP_GATE;
        }
    }
    let table = HostTable::leak_with_capabilities(
        Backend::new(shared),
        generation,
        welcome.identity,
        welcome.feed_version,
        welcome.shred_version,
        host_capabilities,
    );
    let host = host::module_table(table);
    // Design 28.7: the session runs at the lower of the two protocol
    // minors, and the runner sends only what that minor has.
    let minor = welcome.negotiated_minor().unwrap_or(0);
    shared.query.set_protocol_minor(minor);
    let module_info = supervisor::module_info_frame(minor, generation, &module.info);
    if let Err(error) = supervisor::spawn(socket, shared, module_info) {
        eprintln!("mev-runner: control thread: {error}");
        shared.inject.close();
        table.close();
        return Exit::Detached;
    }
    let status = host::startup_get_banks(host, generation);
    eprintln!("mev-runner: attached generation {generation}, K={k}; startup GetBanks -> {status}");
    eprintln!(
        "mev-runner: generation {generation} runs protocol {} (validator {}), feed {}, shred \
         version {}",
        DottedVersion(mev_version(PROTOCOL_MAJOR, minor)),
        DottedVersion(welcome.protocol_version),
        DottedVersion(welcome.feed_version),
        // 0: a validator before protocol 1.3 does not state it.
        welcome.shred_version,
    );

    // 5. Create the module, then become the feed thread.
    let config = &settings.module_config;
    // SAFETY: `host` is leaked and valid for the life of the process;
    // `config` is readable for its length during the call; `create` is the
    // module's `mev_create`, whose library is never unloaded.
    let instance = unsafe { (module.create)(host, config.as_ptr(), config.len()) };
    if instance.is_null() {
        // Stop first: a module thread may already hold stderr.
        shared.request_stop(Exit::Module);
        shared.inject.close();
        eprintln!("mev-runner: mev_create returned NULL");
        table.close();
        let exit = shared.stop().unwrap_or(Exit::Module);
        shared.mark_finished();
        return exit;
    }
    if shared.stop().is_none()
        && let Some(cpu) = settings.cpu
        && let Err(error) = cpu::pin(cpu)
    {
        shared.request_stop(Exit::Usage);
        eprintln!("mev-runner: --cpu {cpu}: {error}");
    }
    let mut stats_line = None;
    if shared.stop().is_none() {
        let on_record = module.on_record;
        let calls = move |kind: u16, flags: u16, seq: u64, ring_id: u32, payload: &[u8]| {
            // SAFETY: `instance` came from `mev_create` and is destroyed
            // only after the feed has returned, on this thread; calls are
            // serial; `payload` is the ring consumer's private copy or a
            // private buffer, valid and unchanged during the call.
            unsafe {
                on_record(
                    instance,
                    kind,
                    flags,
                    seq,
                    ring_id,
                    payload.as_ptr(),
                    payload.len(),
                );
            }
        };
        let mut feed = Feed::new(
            &control,
            rings,
            k,
            generation,
            calls,
            shared,
            settings.idle,
            settings.stats_secs,
        );
        feed.set_module_info(&module.info);
        feed.set_deshred_ring_id((welcome.deshred_ring_id != 0).then_some(welcome.deshred_ring_id));
        let ended = feed.run();
        shared.request_stop(ended);
        stats_line = Some(feed.stats_line());
    }

    // 6. Close, then destroy. `HostTable::close` refuses new host calls and
    // waits for the ones already admitted; nothing on this thread logs
    // between the stop and the close, so a module call blocked in its own
    // `log` cannot keep the close from starting. The control thread ends
    // the process if all this takes longer than its grace period.
    shared.request_stop(Exit::Detached);
    shared.inject.close();
    let exit = shared.stop().unwrap_or(Exit::Detached);
    table.close();
    // SAFETY: `instance` came from `mev_create`, is destroyed exactly once,
    // and no callback is running: the feed ran on this thread and returned.
    unsafe { (module.destroy)(instance) };
    // The control thread's diagnostic, which it never prints itself.
    if let Some(note) = shared.diagnostic() {
        eprintln!("mev-runner: {note}");
    }
    if let Some(line) = stats_line {
        eprintln!("{line}");
    }
    eprintln!("mev-runner: exiting with {}", exit.code());
    shared.mark_finished();
    drop(control);
    drop(regions);
    exit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attach_errors_map_to_exit_codes() {
        assert_eq!(
            shm_exit(ShmError::Os {
                op: "mmap",
                errno: libc::ENOMEM
            }),
            Exit::Detached
        );
        assert_eq!(shm_exit(ShmError::Alloc), Exit::Detached);
        assert_eq!(
            shm_exit(ShmError::Os {
                op: "fcntl",
                errno: libc::EINVAL
            }),
            Exit::Protocol
        );
        assert_eq!(
            shm_exit(ShmError::Seals { have: 0, want: 1 }),
            Exit::Protocol
        );
        assert_eq!(shm_exit(ShmError::Control), Exit::Protocol);
    }
}
