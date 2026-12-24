//! Initialisation of the R words that WP1's runner handles do not expose
//! for writing: `inject_wake_seq` (a bump-only futex word there) and the
//! K + 1 feed tail slots (written by `RunnerRing::mirror_tail` only once a
//! ring is active).
//!
//! Done once per attach, strictly before `runner_ready`, through a short
//! second mapping of the R prefix (RControl and the tail slots, rounded up
//! to a page) made from a duplicate of the R descriptor taken before
//! [`mev_api::shm::RunnerRegions::attach`] consumed the original, and only
//! after `attach` has verified sizes, seals and layout. Each word is
//! written as one atomic store of its declared width at its layout offset;
//! padding, producer headers and ring data are never touched, and nothing
//! is read. The mapping is gone when this returns. V is never written.

use {
    mev_api::layout::{Layout, R_INJECT_WAKE_SEQ, SLOT_BYTES, SLOT_TAIL},
    std::{
        os::fd::{AsRawFd, BorrowedFd},
        sync::atomic::{AtomicU32, AtomicU64, Ordering},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// An offset derived from the layout is misaligned or outside the
    /// prefix (cannot happen for a layout WP1 validated).
    Layout,
    /// The descriptor is not the size the layout requires.
    Size {
        have: u64,
        want: u64,
    },
    Os {
        op: &'static str,
        errno: i32,
    },
}

impl std::fmt::Display for InitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Layout => write!(f, "R prefix offsets do not fit the layout"),
            Self::Size { have, want } => write!(f, "R is {have} bytes, the layout needs {want}"),
            Self::Os { op, errno } => write!(f, "{op}: errno {errno}"),
        }
    }
}

impl InitError {
    /// A limit of this host rather than a fault of the peer.
    pub fn is_resource(&self) -> bool {
        matches!(
            self,
            Self::Os { errno, .. } if matches!(*errno, libc::ENOMEM | libc::EMFILE | libc::ENFILE | libc::EAGAIN)
        )
    }
}

fn os_error(op: &'static str) -> InitError {
    InitError::Os {
        op,
        errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    }
}

/// What to map and which words to zero, as byte offsets into R.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Targets {
    pub map_len: usize,
    pub words32: Vec<usize>,
    pub words64: Vec<usize>,
}

fn word(offset: u64, width: u64, end: u64) -> Result<usize, InitError> {
    let fits = offset.checked_add(width).is_some_and(|stop| stop <= end);
    if !fits || !offset.is_multiple_of(width) {
        return Err(InitError::Layout);
    }
    usize::try_from(offset).map_err(|_| InitError::Layout)
}

/// The prefix to map and the words to zero for `layout`, with `page` the
/// system page size.
pub fn targets(layout: &Layout, page: u64) -> Result<Targets, InitError> {
    let k = layout.query_rsp_ring_id();
    let end = layout
        .ring_tail_offset(k)
        .and_then(|slot| slot.checked_add(SLOT_BYTES))
        .ok_or(InitError::Layout)?;
    if end > layout.r_bytes() || page == 0 {
        return Err(InitError::Layout);
    }
    let map_len = end
        .div_ceil(page)
        .checked_mul(page)
        .filter(|len| *len <= layout.r_bytes())
        .and_then(|len| usize::try_from(len).ok())
        .ok_or(InitError::Layout)?;
    let words32 = vec![word(R_INJECT_WAKE_SEQ, 4, end)?];
    let mut words64 = Vec::new();
    for ring_id in 0..=k {
        let slot = layout.ring_tail_offset(ring_id).ok_or(InitError::Layout)?;
        let tail = slot.checked_add(SLOT_TAIL).ok_or(InitError::Layout)?;
        words64.push(word(tail, 8, end)?);
    }
    Ok(Targets {
        map_len,
        words32,
        words64,
    })
}

/// Zeroes `inject_wake_seq` and every tail slot of R through a temporary
/// mapping of its prefix. `r` must be the R that `attach` verified.
pub fn zero_unexposed(r: BorrowedFd<'_>, layout: &Layout) -> Result<(), InitError> {
    // SAFETY: plain system call.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page = u64::try_from(page).map_err(|_| os_error("sysconf"))?;
    let targets = targets(layout, page)?;

    // SAFETY: an all-zero `stat` is a valid value; `fstat` fills it.
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `stat` is writable.
    if unsafe { libc::fstat(r.as_raw_fd(), &raw mut stat) } != 0 {
        return Err(os_error("fstat"));
    }
    let have = u64::try_from(stat.st_size).unwrap_or(0);
    if have != layout.r_bytes() {
        return Err(InitError::Size {
            have,
            want: layout.r_bytes(),
        });
    }

    // SAFETY: a new shared mapping of the first `map_len` bytes of a file
    // that is at least that long and cannot shrink (sealed).
    let base = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            targets.map_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            r.as_raw_fd(),
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(os_error("mmap"));
    }
    let base = base.cast::<u8>();
    for offset in &targets.words32 {
        // SAFETY: `targets` checked that the word is aligned and inside the
        // prefix, which is mapped; it is only accessed atomically.
        unsafe { AtomicU32::from_ptr(base.add(*offset).cast()) }.store(0, Ordering::SeqCst);
    }
    for offset in &targets.words64 {
        // SAFETY: as above.
        unsafe { AtomicU64::from_ptr(base.add(*offset).cast()) }.store(0, Ordering::SeqCst);
    }
    // SAFETY: exactly the mapping made above; no reference into it remains.
    if unsafe { libc::munmap(base.cast(), targets.map_len) } != 0 {
        return Err(os_error("munmap"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use {
        super::*,
        mev_api::layout::{CONTROL_BYTES, LayoutConfig},
        std::os::fd::{AsFd, FromRawFd, OwnedFd},
    };

    fn layout() -> Layout {
        Layout::new(&LayoutConfig {
            feed_ring_count: 4,
            feed_ring_bytes: 65_536,
            inject_ring_bytes: 32_768,
            query_ring_bytes: 65_536,
        })
        .unwrap()
    }

    fn memfd(len: u64) -> OwnedFd {
        // SAFETY: plain system calls; the descriptor is new.
        unsafe {
            let fd = libc::memfd_create(c"rinit-test".as_ptr(), libc::MFD_CLOEXEC);
            assert!(fd >= 0);
            assert_eq!(libc::ftruncate(fd, i64::try_from(len).unwrap()), 0);
            OwnedFd::from_raw_fd(fd)
        }
    }

    #[test]
    fn targets_cover_control_and_every_tail_slot() {
        let layout = layout();
        let targets = targets(&layout, 4096).unwrap();
        assert_eq!(targets.words32, vec![8]);
        assert_eq!(targets.words64.len(), 5);
        for (ring_id, offset) in targets.words64.iter().enumerate() {
            let slot = layout.ring_tail_offset(ring_id as u32).unwrap();
            assert_eq!(*offset as u64, slot + SLOT_TAIL);
            assert!(*offset as u64 >= CONTROL_BYTES);
        }
        assert_eq!(targets.map_len % 4096, 0);
        assert!(targets.map_len as u64 <= layout.r_bytes());
        assert!(targets.map_len as u64 >= layout.ring_tail_offset(4).unwrap() + SLOT_BYTES);
        assert_eq!(super::targets(&layout, 0), Err(InitError::Layout));
    }

    #[test]
    fn only_the_declared_words_are_written() {
        let layout = layout();
        let fd = memfd(layout.r_bytes());
        let len = usize::try_from(layout.r_bytes()).unwrap();
        // SAFETY: a fresh shared mapping of the whole test file.
        let view = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        assert_ne!(view, libc::MAP_FAILED);
        // SAFETY: the mapping is `len` bytes and only this test uses it.
        let bytes = unsafe { core::slice::from_raw_parts_mut(view.cast::<u8>(), len) };
        bytes.fill(0xAB);

        zero_unexposed(fd.as_fd(), &layout).unwrap();

        let targets = targets(&layout, 4096).unwrap();
        let mut zeroed = vec![false; len];
        for offset in &targets.words32 {
            zeroed[*offset..*offset + 4].fill(true);
        }
        for offset in &targets.words64 {
            zeroed[*offset..*offset + 8].fill(true);
        }
        for (index, byte) in bytes.iter().enumerate() {
            let want = if zeroed[index] { 0 } else { 0xAB };
            assert_eq!(*byte, want, "byte {index}");
        }
        // SAFETY: the mapping made above.
        assert_eq!(unsafe { libc::munmap(view, len) }, 0);
    }

    #[test]
    fn wrong_size_is_refused_before_mapping() {
        let layout = layout();
        let fd = memfd(layout.r_bytes() / 2);
        assert_eq!(
            zero_unexposed(fd.as_fd(), &layout),
            Err(InitError::Size {
                have: layout.r_bytes() / 2,
                want: layout.r_bytes(),
            })
        );
    }
}
