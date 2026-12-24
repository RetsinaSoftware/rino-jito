//! Shared (non-private) futex system calls.
//!
//! The words live in memory shared between two processes at different
//! addresses, so `FUTEX_WAIT` and `FUTEX_WAKE` are used without
//! `FUTEX_PRIVATE_FLAG`.

use crate::park::WaitOutcome;

/// Waits while the word at `addr` equals `expected`, for at most
/// `timeout_ns`.
///
/// # Safety
/// `addr` must point to a 4-byte-aligned `u32` that stays mapped and readable
/// for the duration of the call. The kernel only reads it.
pub unsafe fn wait(addr: *const u32, expected: u32, timeout_ns: u64) -> WaitOutcome {
    // SAFETY: an all-zero `timespec` is a valid value.
    let mut timeout: libc::timespec = unsafe { core::mem::zeroed() };
    timeout.tv_sec =
        libc::time_t::try_from(timeout_ns / 1_000_000_000).unwrap_or(libc::time_t::MAX);
    timeout.tv_nsec = libc::c_long::try_from(timeout_ns % 1_000_000_000).unwrap_or(0);
    // SAFETY: the caller guarantees `addr`; `timeout` outlives the call; the
    // remaining arguments are unused by `FUTEX_WAIT`.
    let result = unsafe {
        libc::syscall(
            libc::SYS_futex,
            addr,
            libc::FUTEX_WAIT,
            expected,
            &raw const timeout,
            core::ptr::null::<u32>(),
            0u32,
        )
    };
    if result == 0 {
        return WaitOutcome::Woken;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EAGAIN) => WaitOutcome::Mismatch,
        Some(libc::ETIMEDOUT) => WaitOutcome::TimedOut,
        Some(libc::EINTR) => WaitOutcome::Interrupted,
        Some(errno) => WaitOutcome::Error(errno),
        None => WaitOutcome::Error(0),
    }
}

/// Wakes up to `count` waiters on the word at `addr`. Returns the number of
/// waiters the kernel woke, or the errno.
///
/// # Safety
/// `addr` must point to a 4-byte-aligned `u32` that stays mapped for the
/// duration of the call.
pub unsafe fn wake(addr: *const u32, count: u32) -> Result<u32, i32> {
    let count = libc::c_int::try_from(count).unwrap_or(libc::c_int::MAX);
    // SAFETY: the caller guarantees `addr`; the remaining arguments are
    // unused by `FUTEX_WAKE`.
    let result = unsafe {
        libc::syscall(
            libc::SYS_futex,
            addr,
            libc::FUTEX_WAKE,
            count,
            core::ptr::null::<libc::timespec>(),
            core::ptr::null::<u32>(),
            0u32,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
    }
    Ok(u32::try_from(result).unwrap_or(u32::MAX))
}
