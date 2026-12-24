//! The host half of the module ABI.
//!
//! [`HostTable`] provides the lifetime and closing rules (design 15.6).
//! `inject` writes to the inject ring of this session when the validator's
//! Welcome advertised `WELCOME_CAP_INJECT` (design 5.4, 6, 15.4), returning
//! `MEV_UNAVAILABLE` (-4) without touching shared memory when `--mev-inject` is
//! disabled and `MEV_CLOSED` (-3) once closed; `INJECT_RESULT` records come
//! back on ring 1 through `mev_on_record`. `query` writes to the query-request
//! ring of this session (design 5.7), and its replies come back through
//! `mev_on_record` from the query-response ring.

use {
    crate::shared::Shared,
    mev_api::{
        abi::{HostBackend, HostTable, MEV_CLOSED, MevHost, Refused},
        wire::{GetBanks, KIND_GET_BANKS},
    },
};

/// Longest module log message printed, in bytes.
pub const MAX_LOG_BYTES: usize = 4096;

pub struct Backend {
    shared: &'static Shared,
}

impl Backend {
    pub fn new(shared: &'static Shared) -> Self {
        Self { shared }
    }
}

impl HostBackend for Backend {
    /// -2 for anything other than a valid 6.1 `InjectRequest` for this
    /// session's generation with a strictly increasing `request_id`, -4 when
    /// `--mev-inject` is not enabled for this session, -1 if the inject ring
    /// has no room, -3 once closed.
    fn inject(&self, request: &[u8]) -> Result<(), Refused> {
        self.shared.inject.send(request)
    }

    /// Never `Dropped`: a newer subscription replaces an unsent one.
    fn subscribe(&self, body: &[u8]) -> Result<(), Refused> {
        self.shared.subscribe.push(body)
    }

    /// -2 for anything but a request of design 5.7 for this session's
    /// generation, -4 for one whose kind the session's protocol minor does
    /// not have, -1 if the query-request ring has no room.
    fn query(&self, kind: u16, request: &[u8]) -> Result<(), Refused> {
        self.shared.query.send(kind, request)
    }

    /// -2 for anything other than a valid ABI 1.2 `GateDecision` for this
    /// session's generation, -4 when the validator did not advertise
    /// `WELCOME_CAP_GATE`, -1 if the inject ring has no room, -3 once closed.
    fn gate_decision(&self, decision: &[u8]) -> Result<(), Refused> {
        self.shared.inject.send_gate_decision(decision)
    }

    fn log(&self, level: u32, message: &[u8]) {
        let shown = message.get(..MAX_LOG_BYTES).unwrap_or(message);
        let cut = if shown.len() < message.len() {
            " [cut]"
        } else {
            ""
        };
        eprintln!(
            "mev-runner: module[{level}]: {}{cut}",
            String::from_utf8_lossy(shown).escape_debug()
        );
    }
}

/// The table passed to `mev_create`: leaked, valid for the life of the
/// process.
pub fn module_table(table: &'static HostTable<Backend>) -> &'static MevHost {
    table.table()
}

/// The `GetBanks` the runner issues once after attach (design 5.3), with
/// query id 0. It goes through the module's table; its reply reaches the
/// module like any other. Returns the status.
pub fn startup_get_banks(host: &'static MevHost, generation: u64) -> i32 {
    let request = GetBanks {
        query_id: mev_api::bank_tree::STARTUP_QUERY_ID,
        generation,
    };
    let mut buf = [0u8; GetBanks::SIZE];
    let Ok(len) = request.encode(&mut buf) else {
        return mev_api::abi::MEV_INVALID;
    };
    let Some(query) = host.query else {
        return MEV_CLOSED;
    };
    // SAFETY: `ctx` and `query` come from the leaked table; the buffer is
    // readable for `len` bytes.
    unsafe { query(host.ctx, KIND_GET_BANKS, buf.as_ptr(), len) }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use {
        super::*,
        crate::{exit::Exit, rinit},
        mev_api::{
            abi::{
                FEED_VERSION, Host, MEV_ABI_VERSION, MEV_DROPPED, MEV_HOST_CAP_GATE,
                MEV_HOST_CAP_INJECT, MEV_HOST_SIZE, MEV_INVALID, MEV_OK, MEV_UNAVAILABLE,
            },
            access::Store32,
            layout::{KIND_GATE_DECISION, KIND_INJECT_REQUEST, LayoutConfig, Limits},
            park::WaitWord,
            ring::Poll,
            shm::{RunnerRegions, ValidatorRegion},
            wire::{
                ChangedScope, Framing, GateDecision, GateDecisionKind, GetAccounts,
                GetChangedAccounts, InjectRequest, InjectRequestView, KIND_GET_ACCOUNTS,
                KIND_GET_CHANGED_ACCOUNTS, SubscribeHeader, encode_get_accounts,
                encode_get_changed_accounts, encode_inject_request, encode_subscribe,
            },
        },
        std::os::fd::AsFd,
    };

    fn leak_session_with_caps(
        generation: u64,
        capabilities: u64,
    ) -> (
        &'static Shared,
        &'static HostTable<Backend>,
        &'static MevHost,
    ) {
        let shared: &'static Shared = Box::leak(Box::new(Shared::new(generation)));
        let table = HostTable::leak_with_capabilities(
            Backend::new(shared),
            generation,
            [9; 32],
            FEED_VERSION,
            0x5A5A,
            capabilities,
        );
        (shared, table, module_table(table))
    }

    fn leak_session(
        generation: u64,
    ) -> (
        &'static Shared,
        &'static HostTable<Backend>,
        &'static MevHost,
    ) {
        leak_session_with_caps(generation, 0)
    }

    fn encode_inject(request_id: u64, generation: u64, tx: &[u8]) -> Vec<u8> {
        let fixed = InjectRequest {
            request_id,
            generation,
            target_slot: 42,
            target_bank_id: 7,
            ..InjectRequest::ZERO
        };
        let mut buf = vec![0u8; InjectRequest::SIZE + 64 + tx.len()];
        let len = encode_inject_request(&mut buf, &fixed, &[tx]).unwrap();
        buf.truncate(len);
        buf
    }

    fn subscribe_body() -> Vec<u8> {
        let header = SubscribeHeader {
            sub_version: 1,
            flags: 0,
            max_account_bytes: 0,
            num_owner_programs: 0,
            num_accounts: 0,
        };
        let mut out = vec![0u8; SubscribeHeader::SIZE];
        let len = encode_subscribe(&mut out, &header, &[], &[]).unwrap();
        out.truncate(len);
        out
    }

    #[test]
    fn inject_is_unavailable_when_disabled_and_closed_after_close() {
        let (shared, table, host) = leak_session(5);
        assert_eq!(host.size, MEV_HOST_SIZE);
        assert_eq!(host.abi_version, MEV_ABI_VERSION);
        assert_eq!(host.capabilities, 0);
        assert_eq!(host.generation, 5);
        assert_eq!(host.identity, [9; 32]);
        assert_eq!(host.shred_version, 0x5A5A);

        // SAFETY: `host` is a valid leaked ABI 1.1 `MevHost` table.
        let wrapped = unsafe { Host::from_raw(host) }.unwrap();
        assert_eq!(wrapped.capabilities(), 0);
        assert!(!wrapped.inject_enabled());

        let valid = encode_inject(1, 5, &[1, 2, 3, 4]);
        let wrong_gen = encode_inject(2, 6, &[1, 2, 3, 4]);
        let junk = [1u8; 64];
        let inject = host.inject.unwrap();

        // SAFETY: the table's function with its own ctx and valid buffers
        // (and NULL, which `HostTable` checks before reading).
        unsafe {
            assert_eq!(
                inject(host.ctx, valid.as_ptr(), valid.len()),
                MEV_UNAVAILABLE
            );
            assert_eq!(
                inject(host.ctx, wrong_gen.as_ptr(), wrong_gen.len()),
                MEV_INVALID
            );
            assert_eq!(inject(host.ctx, junk.as_ptr(), junk.len()), MEV_INVALID);
            assert_eq!(inject(host.ctx, core::ptr::null(), 64), MEV_INVALID);
        }
        assert_eq!(
            shared.inject.counts(),
            crate::shared::InjectCounts {
                sent: 0,
                dropped: 0,
                invalid: 2,
                unavailable: 1,
                wakes: 0,
                ..Default::default()
            }
        );

        // Closing the inject channel turns subsequent calls into MEV_CLOSED
        // even before `HostTable::close`.
        shared.inject.close();
        // SAFETY: as above.
        unsafe {
            assert_eq!(inject(host.ctx, valid.as_ptr(), valid.len()), MEV_CLOSED);
            assert_eq!(inject(host.ctx, junk.as_ptr(), junk.len()), MEV_CLOSED);
        }
        assert!(!table.is_closed());

        table.close();
        // SAFETY: as above.
        unsafe {
            assert_eq!(inject(host.ctx, core::ptr::null(), 64), MEV_CLOSED);
        }
    }

    #[test]
    fn inject_validates_publishes_wakes_drops_and_closes() {
        let generation = 5;
        let cfg = LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 65_536,
            inject_ring_bytes: 65_536,
            query_ring_bytes: 65_536,
        };
        let limits = Limits::default();
        let validator = ValidatorRegion::create(&cfg, &limits).unwrap();
        let mut v_inject_tail = validator.take_inject_tail().unwrap();
        let v_ctrl = validator.control().unwrap();
        let session = validator.new_session(generation).unwrap();
        let mut consumer = session.take_inject_consumer().unwrap();
        let s_ctrl = session.control().unwrap();

        let v_fd = validator.fd().try_clone_to_owned().unwrap();
        let r_fd = session.fd().try_clone_to_owned().unwrap();
        let r_init_fd = r_fd.try_clone().unwrap();
        let regions = RunnerRegions::attach(
            v_fd,
            r_fd,
            &validator.layout().welcome(),
            &limits,
            generation,
        )
        .unwrap();
        rinit::zero_unexposed(r_init_fd.as_fd(), regions.layout()).unwrap();
        drop(r_init_fd);

        let producer = regions.take_inject_producer().unwrap();
        let r_ctrl = regions.control().unwrap();

        let (shared, table, host) =
            leak_session_with_caps(generation, MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE);
        shared
            .inject
            .open(producer, r_ctrl.inject_parked, r_ctrl.inject_wake, true);

        // SAFETY: `host` is a valid leaked ABI 1.2 `MevHost` table.
        let wrapped = unsafe { Host::from_raw(host) }.unwrap();
        assert_eq!(
            wrapped.capabilities(),
            MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE
        );
        assert!(wrapped.inject_enabled());
        assert!(wrapped.gate_enabled());

        let inject = host.inject.unwrap();

        // 1. Unparked publish succeeds without bumping `inject_wake`.
        v_ctrl.inject_parked.store_seq_cst(0);
        let req10 = encode_inject(10, generation, &[0xAA; 32]);
        // SAFETY: valid table ctx and buffer.
        assert_eq!(
            unsafe { inject(host.ctx, req10.as_ptr(), req10.len()) },
            MEV_OK
        );
        assert_eq!(s_ctrl.inject_wake.snapshot(), 0);
        match consumer.poll().unwrap() {
            Poll::Record(rec) => {
                assert_eq!(rec.header().kind, KIND_INJECT_REQUEST);
                let view = InjectRequestView::parse(rec.payload(), Framing::Exact).unwrap();
                assert_eq!(view.request_id(), 10);
                assert_eq!(view.generation(), generation);
            }
            other => panic!("expected inject record, got {other:?}"),
        }
        v_inject_tail.publish(generation, consumer.tail());

        // 2. Parked `mevInject` gets bumped and woken on publish.
        v_ctrl.inject_parked.store_seq_cst(1);
        let req20 = encode_inject(20, generation, &[0xBB; 32]);
        // SAFETY: valid table ctx and buffer.
        assert_eq!(
            unsafe { inject(host.ctx, req20.as_ptr(), req20.len()) },
            MEV_OK
        );
        assert_eq!(s_ctrl.inject_wake.snapshot(), 1);
        match consumer.poll().unwrap() {
            Poll::Record(rec) => {
                let view = InjectRequestView::parse(rec.payload(), Framing::Exact).unwrap();
                assert_eq!(view.request_id(), 20);
            }
            other => panic!("expected inject record, got {other:?}"),
        }
        v_inject_tail.publish(generation, consumer.tail());
        v_ctrl.inject_parked.store_seq_cst(0);

        // 3. Malformed wire, wrong generation, and non-monotonic `request_id`
        //    all return MEV_INVALID without advancing `InjectOrder` or
        //    touching the ring.
        let wrong_gen = encode_inject(30, generation + 1, &[0xCC; 16]);
        let truncated = &req20[..req20.len() - 1];
        let mut trailing = req20.clone();
        trailing.push(0);
        let dup20 = encode_inject(20, generation, &[0xCC; 16]);
        let back19 = encode_inject(19, generation, &[0xCC; 16]);
        let zero0 = encode_inject(0, generation, &[0xCC; 16]);
        for bad in [
            wrong_gen.as_slice(),
            truncated,
            trailing.as_slice(),
            dup20.as_slice(),
            back19.as_slice(),
            zero0.as_slice(),
        ] {
            // SAFETY: valid table ctx and buffer.
            assert_eq!(
                unsafe { inject(host.ctx, bad.as_ptr(), bad.len()) },
                MEV_INVALID
            );
        }
        assert!(matches!(consumer.poll().unwrap(), Poll::Empty));

        // Wrong generation with request_id=30 did not advance InjectOrder: 25 still succeeds.
        let req25 = encode_inject(25, generation, &[0xDD; 16]);
        // SAFETY: valid table ctx and buffer.
        assert_eq!(
            unsafe { inject(host.ctx, req25.as_ptr(), req25.len()) },
            MEV_OK
        );
        match consumer.poll().unwrap() {
            Poll::Record(rec) => {
                let view = InjectRequestView::parse(rec.payload(), Framing::Exact).unwrap();
                assert_eq!(view.request_id(), 25);
            }
            other => panic!("expected inject record, got {other:?}"),
        }
        v_inject_tail.publish(generation, consumer.tail());

        // 4. Filling the 64 KiB ring without consuming returns MEV_DROPPED non-blockingly.
        let mut next_id = 100u64;
        let mut dropped = false;
        for _ in 0..512 {
            let req = encode_inject(next_id, generation, &[0xEE; 512]);
            next_id += 1;
            // SAFETY: valid table ctx and buffer.
            let rc = unsafe { inject(host.ctx, req.as_ptr(), req.len()) };
            if rc == MEV_DROPPED {
                dropped = true;
                break;
            }
            assert_eq!(rc, MEV_OK);
        }
        assert!(
            dropped,
            "64 KiB inject ring should fill and return MEV_DROPPED"
        );

        // Drain the ring and confirm publishing resumes.
        while matches!(consumer.poll().unwrap(), Poll::Record(_)) {}
        v_inject_tail.publish(generation, consumer.tail());
        let resumed = encode_inject(next_id, generation, &[0xFF; 32]);
        // SAFETY: valid table ctx and buffer.
        assert_eq!(
            unsafe { inject(host.ctx, resumed.as_ptr(), resumed.len()) },
            MEV_OK
        );
        while matches!(consumer.poll().unwrap(), Poll::Record(_)) {}
        v_inject_tail.publish(generation, consumer.tail());

        // 4b. GateDecision publishes on KIND_GATE_DECISION without touching InjectOrder.
        v_ctrl.inject_parked.store_seq_cst(1);
        let sig = [0x42u8; 64];
        assert_eq!(
            wrapped.gate_decision(42, sig, GateDecisionKind::DoneNoArb),
            Ok(())
        );
        assert_eq!(s_ctrl.inject_wake.snapshot(), 2);
        match consumer.poll().unwrap() {
            Poll::Record(rec) => {
                assert_eq!(rec.header().kind, KIND_GATE_DECISION);
                let gd = GateDecision::parse(rec.payload(), Framing::RingPayload).unwrap();
                assert_eq!(gd.generation, generation);
                assert_eq!(gd.slot, 42);
                assert_eq!(gd.trigger_signature, sig);
                assert_eq!(gd.decision_kind(), Some(GateDecisionKind::DoneNoArb));
            }
            other => panic!("expected gate decision record, got {other:?}"),
        }
        v_inject_tail.publish(generation, consumer.tail());
        v_ctrl.inject_parked.store_seq_cst(0);

        let counts = shared.inject.counts();
        assert!(counts.sent >= 4);
        assert_eq!(counts.dropped, 1);
        assert_eq!(counts.invalid, 6);
        assert_eq!(counts.unavailable, 0);
        assert_eq!(counts.wakes, 2);
        assert_eq!(counts.gate_sent, 1);
        assert_eq!(counts.gate_invalid, 0);
        assert_eq!(counts.gate_unavailable, 0);

        // 5. Shutdown / stop immediately closes `InjectChannel` -> MEV_CLOSED.
        shared.request_stop(Exit::Detached);
        let after_stop = encode_inject(next_id + 1, generation, &[0x11; 16]);
        // SAFETY: valid table ctx and buffer.
        assert_eq!(
            unsafe { inject(host.ctx, after_stop.as_ptr(), after_stop.len()) },
            MEV_CLOSED
        );
        table.close();
        // SAFETY: valid table ctx and buffer.
        assert_eq!(
            unsafe { inject(host.ctx, after_stop.as_ptr(), after_stop.len()) },
            MEV_CLOSED
        );
    }

    /// Only a request the validator would take is passed on; without a ring
    /// it is dropped, and after the close nothing is looked at.
    #[test]
    fn a_query_is_checked_before_it_is_sent() {
        let (shared, table, host) = leak_session(5);
        let query = host.query.unwrap();
        let mut accounts = vec![0u8; 256];
        let fixed = GetAccounts {
            query_id: 1,
            generation: 5,
            ..GetAccounts::ZERO
        };
        let len = encode_get_accounts(&mut accounts, &fixed, &[[3; 32]]).unwrap();
        let foreign = GetAccounts {
            generation: 6,
            ..fixed
        };
        let mut other = vec![0u8; 256];
        let other_len = encode_get_accounts(&mut other, &foreign, &[[3; 32]]).unwrap();
        // SAFETY: the table's function with its own ctx and valid buffers.
        unsafe {
            // No ring in this session: valid requests are dropped.
            assert_eq!(startup_get_banks(host, 5), MEV_DROPPED);
            assert_eq!(
                query(host.ctx, KIND_GET_ACCOUNTS, accounts.as_ptr(), len),
                MEV_DROPPED
            );
            // Another generation, a cut body, trailing bytes, the wrong
            // kind for the body, and a kind that does not exist.
            assert_eq!(startup_get_banks(host, 6), MEV_INVALID);
            assert_eq!(
                query(host.ctx, KIND_GET_ACCOUNTS, other.as_ptr(), other_len),
                MEV_INVALID
            );
            for (kind, len) in [
                (KIND_GET_ACCOUNTS, len - 1),
                (KIND_GET_ACCOUNTS, len + 8),
                (KIND_GET_BANKS, len),
                (99, len),
            ] {
                assert_eq!(query(host.ctx, kind, accounts.as_ptr(), len), MEV_INVALID);
            }
        }
        let counts = shared.query.counts();
        assert_eq!((counts.sent, counts.dropped, counts.invalid), (0, 2, 6));
        table.close();
        // SAFETY: as above.
        unsafe {
            assert_eq!(
                query(host.ctx, KIND_GET_ACCOUNTS, accounts.as_ptr(), len),
                MEV_CLOSED
            );
        }
        assert_eq!(startup_get_banks(host, 5), MEV_CLOSED);
        assert_eq!(shared.query.counts(), counts);
    }

    /// Acceptance test g of the pool cache design, B2, the runner's side:
    /// in a session below protocol 1.2 a `GetChangedAccounts` is answered
    /// -4 and does not come as far as the ring; a malformed one is still
    /// -2; the kinds of the session's minor are passed on as before.
    #[test]
    fn a_request_above_the_negotiated_minor_is_unavailable_and_not_sent() {
        let (shared, _table, host) = leak_session(5);
        let query = host.query.unwrap();
        let mut changed = vec![0u8; 256];
        let fixed = GetChangedAccounts::new(7, 5, ChangedScope::FromSlot(100));
        let len = encode_get_changed_accounts(&mut changed, &fixed, &[[4; 32]]).unwrap();
        let ask = |len: usize| {
            // SAFETY: the table's function with its own ctx and a buffer
            // that is readable for `len` bytes.
            unsafe { query(host.ctx, KIND_GET_CHANGED_ACCOUNTS, changed.as_ptr(), len) }
        };
        let counts = || {
            let counts = shared.query.counts();
            (
                counts.sent,
                counts.dropped,
                counts.invalid,
                counts.unavailable,
            )
        };
        // Before the Welcome is read, and in sessions at 1.0 and 1.1.
        assert_eq!(ask(len), MEV_UNAVAILABLE);
        for minor in [0, 1] {
            shared.query.set_protocol_minor(minor);
            assert_eq!(ask(len), MEV_UNAVAILABLE, "1.{minor}");
            assert_eq!(ask(len - 1), MEV_INVALID, "1.{minor}");
            // No ring in this session: a request that is passed on is
            // dropped at the ring, so these two came that far.
            assert_eq!(startup_get_banks(host, 5), MEV_DROPPED, "1.{minor}");
        }
        assert_eq!(counts(), (0, 2, 2, 3));
        // At 1.2 it is passed on like the others.
        for minor in [2, 3] {
            shared.query.set_protocol_minor(minor);
            assert_eq!(ask(len), MEV_DROPPED, "1.{minor}");
        }
        assert_eq!(counts(), (0, 4, 2, 3));
    }

    #[test]
    fn subscribe_accepts_until_closed() {
        let (shared, table, host) = leak_session(8);
        let body = subscribe_body();
        let subscribe = host.subscribe.unwrap();
        // SAFETY: the table's function with its own ctx and a valid buffer.
        unsafe {
            // Nothing is sent meanwhile, and still none is dropped.
            for _ in 0..100 {
                assert_eq!(subscribe(host.ctx, body.as_ptr(), body.len()), MEV_OK);
            }
            assert_eq!(subscribe(host.ctx, body.as_ptr(), 3), MEV_INVALID);
        }
        let open = shared.subscribe.counts();
        assert_eq!((open.queued, open.replaced, open.invalid), (100, 99, 1));
        table.close();
        // SAFETY: as above.
        unsafe {
            assert_eq!(subscribe(host.ctx, body.as_ptr(), body.len()), MEV_CLOSED);
            assert_eq!(
                (host.inject.unwrap())(host.ctx, body.as_ptr(), 1),
                MEV_CLOSED
            );
            // `log` is a no-op once closed; `now_ns` keeps working.
            (host.log.unwrap())(host.ctx, 1, b"x".as_ptr(), 1);
            assert!((host.now_ns.unwrap())(host.ctx) > 0);
        }
        assert_eq!(shared.subscribe.counts(), open);
    }
}
