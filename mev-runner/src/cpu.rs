//! CPU affinity of the feed thread.

const MASK_WORDS: usize = 16; // 1024 CPUs

fn mask_ptr(mask: &mut [u64; MASK_WORDS]) -> *mut libc::cpu_set_t {
    mask.as_mut_ptr().cast()
}

fn bit(cpu: usize) -> Option<(usize, u64)> {
    let word = cpu.checked_div(64)?;
    let shift = u32::try_from(cpu.checked_rem(64)?).ok()?;
    (word < MASK_WORDS).then(|| (word, 1u64.checked_shl(shift).unwrap_or(0)))
}

/// Whether the calling thread may run on `cpu`. Checked before connecting,
/// so an impossible `--cpu` never spends an attach.
pub fn allowed(cpu: usize) -> Result<bool, String> {
    let Some((word, mask_bit)) = bit(cpu) else {
        return Ok(false);
    };
    let mut mask = [0u64; MASK_WORDS];
    // SAFETY: `mask` is a writable bitmask of the size passed; 0 is the
    // calling thread.
    let rc =
        unsafe { libc::sched_getaffinity(0, core::mem::size_of_val(&mask), mask_ptr(&mut mask)) };
    if rc != 0 {
        return Err(format!(
            "sched_getaffinity: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(mask.get(word).is_some_and(|value| value & mask_bit != 0))
}

/// Pins the calling thread to `cpu` and confirms that it runs there.
pub fn pin(cpu: usize) -> Result<(), String> {
    let Some((word, mask_bit)) = bit(cpu) else {
        return Err(format!("cpu {cpu} out of range"));
    };
    let mut mask = [0u64; MASK_WORDS];
    if let Some(slot) = mask.get_mut(word) {
        *slot = mask_bit;
    }
    // SAFETY: `mask` is a valid bitmask of the size passed; 0 is the calling
    // thread.
    let rc =
        unsafe { libc::sched_setaffinity(0, core::mem::size_of_val(&mask), mask_ptr(&mut mask)) };
    if rc != 0 {
        return Err(format!(
            "sched_setaffinity({cpu}): {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: no preconditions.
    let on = unsafe { libc::sched_getcpu() };
    if usize::try_from(on).ok() != Some(cpu) {
        return Err(format!("pinned to cpu {cpu} but running on {on}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_bits() {
        assert_eq!(bit(0), Some((0, 1)));
        assert_eq!(bit(63), Some((0, 1 << 63)));
        assert_eq!(bit(64), Some((1, 1)));
        assert_eq!(bit(1023), Some((15, 1 << 63)));
        assert_eq!(bit(1024), None);
    }

    #[test]
    fn out_of_range_cpu_is_not_allowed() {
        assert_eq!(allowed(1024), Ok(false));
        assert!(pin(1024).is_err());
    }
}
