//! Real kernel refusals of the feed memory policy's calls (design 29.1,
//! 29.2), for tests: a seccomp filter on the calling thread. Not a security
//! boundary: it matches the system call number, and for `mprotect` only the
//! length and protection.

use super::last_errno;

/// What [`filter_numa_policy_calls`] makes one memory policy call do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyCall {
    Allow,
    /// Fail with this errno; the kernel's handler is not reached.
    Fail(i32),
    /// Kill the process: the call must never be made.
    Kill,
}

/// One `mprotect` that [`filter_feed_calls`] treats as told: of exactly
/// `len` bytes to exactly `prot`, at any address. A feed mapping is given
/// its protection this way only after a bind (design 29.2 item 4), with the
/// length of the region (V's `v_bytes`, R's `r_bytes`, also on huge pages)
/// and `PROT_READ | PROT_WRITE` for V, `PROT_READ` for R.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectCall {
    pub len: u64,
    pub prot: libc::c_int,
    pub action: PolicyCall,
}

/// Has the kernel treat `get_mempolicy` and `mbind` on the calling thread as
/// told and allow every other call (and sets `no_new_privs`). The filter
/// applies to every thread the calling thread creates afterwards and can
/// never be removed: for a test process of its own, such as a re-executed
/// test binary. Returns the errno of a refused `prctl`.
pub fn filter_numa_policy_calls(get_mempolicy: PolicyCall, mbind: PolicyCall) -> Result<(), i32> {
    filter_feed_calls(get_mempolicy, mbind, &[])
}

/// [`filter_numa_policy_calls`], and each `mprotect` that matches one of
/// `protect` (the first that matches) treated as told; every other
/// `mprotect` is allowed.
pub fn filter_feed_calls(
    get_mempolicy: PolicyCall,
    mbind: PolicyCall,
    protect: &[ProtectCall],
) -> Result<(), i32> {
    /// Offsets in `struct seccomp_data` (`nr` at 0, `args` at 16, eight
    /// bytes each) of the halves this filter reads, on a little-endian
    /// target (the crate root requires one): `mprotect`'s length, both
    /// halves, and the low half of its `int` protection.
    const LEN_LOW: u32 = 24;
    const LEN_HIGH: u32 = 28;
    const PROT_LOW: u32 = 32;
    /// Instructions of one `mprotect` rule below.
    const RULE: usize = 7;
    let action = |call: PolicyCall| match call {
        PolicyCall::Allow => libc::SECCOMP_RET_ALLOW,
        PolicyCall::Fail(errno) => {
            libc::SECCOMP_RET_ERRNO | (u32::try_from(errno).unwrap_or(0) & libc::SECCOMP_RET_DATA)
        }
        PolicyCall::Kill => libc::SECCOMP_RET_KILL_PROCESS,
    };
    let instruction = |code: u32, jf: u8, k: u32| libc::sock_filter {
        code: u16::try_from(code).unwrap_or(u16::MAX),
        jt: 0,
        jf,
        k,
    };
    let number = |call: libc::c_long| u32::try_from(call).unwrap_or(u32::MAX);
    let load = |offset: u32| instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, offset);
    // Equal: the next instruction, else `skip` more.
    let is = |skip: u8, k: u32| instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, skip, k);
    let ret = |k| instruction(libc::BPF_RET | libc::BPF_K, 0, k);
    let rules = protect
        .len()
        .checked_mul(RULE)
        .and_then(|count| u8::try_from(count).ok())
        .ok_or(libc::EINVAL)?;
    let mut program = vec![
        // `seccomp_data.nr`, at offset 0.
        load(0),
        is(1, number(libc::SYS_get_mempolicy)),
        ret(action(get_mempolicy)),
        is(1, number(libc::SYS_mbind)),
        ret(action(mbind)),
        // Any other call than `mprotect` jumps past every rule.
        is(rules, number(libc::SYS_mprotect)),
    ];
    for call in protect {
        let low = u32::try_from(call.len & u64::from(u32::MAX)).unwrap_or(u32::MAX);
        let high = call
            .len
            .checked_shr(32)
            .and_then(|high| u32::try_from(high).ok())
            .unwrap_or(u32::MAX);
        let prot = u32::from_ne_bytes(call.prot.to_ne_bytes());
        // A mismatch jumps to the next rule (or the final allow).
        program.extend([
            load(LEN_LOW),
            is(5, low),
            load(LEN_HIGH),
            is(3, high),
            load(PROT_LOW),
            is(1, prot),
            ret(action(call.action)),
        ]);
    }
    program.push(ret(libc::SECCOMP_RET_ALLOW));
    let filter = libc::sock_fprog {
        len: libc::c_ushort::try_from(program.len()).map_err(|_| libc::EINVAL)?,
        filter: program.as_mut_ptr(),
    };
    let (one, zero): (libc::c_ulong, libc::c_ulong) = (1, 0);
    // SAFETY: `prctl` with integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) } != 0 {
        return Err(last_errno());
    }
    let mode = libc::c_ulong::from(libc::SECCOMP_MODE_FILTER);
    // SAFETY: `filter` points to `program`; both outlive the call, and the
    // kernel copies the program.
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, mode, &raw const filter) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}
