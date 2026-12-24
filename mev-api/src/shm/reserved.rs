//! Creation of the validator's own mappings of V and R (design 29.2). What
//! the creating thread does is decided before anything is mapped. Only a
//! mapping that will be bound is mapped `PROT_NONE`, bound while no page can
//! be populated, even under `mlockall(MCL_FUTURE)`, and only then given its
//! protection. With the policy off, under an inherited policy, or after a
//! refused query, the mapping is made with its protection directly and no
//! other call is made (item 4). If the bind or that `mprotect` is refused,
//! the attempt is dropped with its file, whose shared policy may outlive the
//! mapping, and the region is made directly on a fresh file. A peer's
//! mappings, and the seal self-test, are made by [`Mapping::new`].

use super::*;

/// The node mask of a bind, on the creating thread's stack.
type NodeMask = [libc::c_ulong; NODE_MASK_WORDS];

/// A new mapping of the validator's own V or R that cannot be accessed yet.
/// The field is private to this module, so the mapping cannot be read or
/// written before [`Self::open`]; dropping it unmaps the range.
pub(super) struct Reserved(Mapping);

impl Reserved {
    /// Maps `fd` `PROT_NONE`, for use read-write if `writable`, else
    /// read-only.
    pub(super) fn new(fd: BorrowedFd<'_>, len: u64, writable: bool) -> Result<Self, ShmError> {
        Mapping::map(fd, len, libc::PROT_NONE, writable).map(Self)
    }

    /// Gives the mapping its protection and hands it out. On failure the
    /// range is unmapped and the error returned.
    pub(super) fn open(self) -> Result<Arc<Mapping>, ShmError> {
        let prot = Mapping::prot(self.0.writable);
        // SAFETY: the range is exactly this live mapping; only its
        // protection changes, and nothing refers to it yet.
        let result = unsafe { libc::mprotect(self.0.base.as_ptr().cast(), self.0.len, prot) };
        if result != 0 {
            return Err(os_error("mprotect"));
        }
        Ok(Arc::new(self.0))
    }

    /// Told who unmapped this range, as [`Mapping`]'s own report.
    #[cfg(test)]
    pub(super) fn report_unmap(&self, report: std::sync::mpsc::Sender<(libc::pid_t, libc::c_int)>) {
        assert!(self.0.unmap_report.set(report).is_ok());
    }
}

/// Creates the file of V or R (`memfd` `name` with `flags`, `len` bytes)
/// and maps it on the calling thread for use read-write if `writable`, else
/// read-only, with the feed memory policy if `enabled` (design 29.1, 29.2).
/// Returns the file, the mapping with its protection, nothing touched yet,
/// and the policy's outcome, which `noted` is told as soon as it is final,
/// before any later step that may fail.
///
/// Without a bind ([`intent`]) the file is mapped with its protection
/// directly. Otherwise it is mapped `PROT_NONE` and bound, then given its
/// protection. A refused bind keeps its errno; a refused `mprotect` is
/// [`NumaPolicy::Refused`] with its errno, `ENOSYS` included (it is not a
/// memory policy call). Either way that mapping and its file are dropped,
/// in that order, and the region is made directly on a fresh file with the
/// same flags. Every attempt is made anew: a refusal on one region does not
/// skip the policy on the next. Failures to create the file or the direct
/// mapping are returned.
pub(super) fn create(
    name: &CStr,
    flags: libc::c_uint,
    len: u64,
    writable: bool,
    enabled: bool,
    noted: impl FnOnce(NumaPolicy),
) -> Result<(OwnedFd, Arc<Mapping>, NumaPolicy), ShmError> {
    let mut nodes: NodeMask = [0; NODE_MASK_WORDS];
    let outcome = match intent(enabled, &mut nodes) {
        Some(direct) => direct,
        None => {
            let fd = backing(name, flags, len)?;
            let reserved = Reserved::new(fd.as_fd(), len, writable)?;
            #[cfg(test)]
            at_boundary(&reserved.0);
            match reserved.0.bind(&nodes) {
                NumaPolicy::Applied => match reserved.open() {
                    Ok(map) => {
                        noted(NumaPolicy::Applied);
                        return Ok((fd, map, NumaPolicy::Applied));
                    }
                    // Unmapped by `open`; the file is dropped below.
                    Err(ShmError::Os {
                        op: "mprotect",
                        errno,
                    }) => NumaPolicy::Refused { errno },
                    Err(error) => return Err(error),
                },
                refused => {
                    drop(reserved);
                    refused
                }
            }
            // `fd` is dropped here, after its mapping: neither was exposed.
        }
    };
    noted(outcome);
    let fd = backing(name, flags, len)?;
    let map = Mapping::new(fd.as_fd(), len, writable)?;
    Ok((fd, map, outcome))
}

/// A new memfd `name` of `len` bytes.
fn backing(name: &CStr, flags: libc::c_uint, len: u64) -> Result<OwnedFd, ShmError> {
    let fd = memfd(name, flags)?;
    set_len(fd.as_fd(), len)?;
    Ok(fd)
}

/// What the calling thread does with a new mapping: `None` to bind it over
/// `nodes`, which are then the nodes it may allocate on; otherwise the
/// outcome of a mapping made directly. With `enabled` false no call is made
/// ([`NumaPolicy::Off`]). Otherwise the thread's own policy is read (mode
/// only, no flags): anything but `MPOL_DEFAULT` is kept and nothing is bound
/// ([`NumaPolicy::Inherited`]). Under the default the allowed nodes are read
/// ([`allowed_nodes`]). A refused query is the outcome.
fn intent(enabled: bool, nodes: &mut NodeMask) -> Option<NumaPolicy> {
    if !enabled {
        return Some(NumaPolicy::Off);
    }
    match thread_policy_mode() {
        Err(errno) => Some(NumaPolicy::of_errno(errno)),
        Ok(libc::MPOL_DEFAULT) => allowed_nodes(nodes).err(),
        Ok(_) => Some(NumaPolicy::Inherited),
    }
}

/// Fills `nodes` with the nodes `get_mempolicy(MPOL_F_MEMS_ALLOWED)`
/// reports for the calling thread. An empty mask is refused with `EINVAL`.
fn allowed_nodes(nodes: &mut NodeMask) -> Result<(), NumaPolicy> {
    // SAFETY: `nodes` is writable for the `NODE_MASK_MAXNODE - 1` bits the
    // kernel may write; no mode is asked for and no address given.
    let queried = unsafe {
        libc::syscall(
            libc::SYS_get_mempolicy,
            core::ptr::null_mut::<libc::c_int>(),
            nodes.as_mut_ptr(),
            NODE_MASK_MAXNODE,
            core::ptr::null_mut::<libc::c_void>(),
            MPOL_F_MEMS_ALLOWED,
        )
    };
    if queried != 0 {
        return Err(NumaPolicy::of_errno(last_errno()));
    }
    if nodes.iter().all(|word| *word == 0) {
        return Err(NumaPolicy::Refused {
            errno: libc::EINVAL,
        });
    }
    Ok(())
}

impl Mapping {
    /// The feed memory policy (design 29.1): `mbind(MPOL_BIND)` of this
    /// whole mapping over exactly `nodes`. No mode flag (so no
    /// `MPOL_F_NUMA_BALANCING`) and no `MPOL_MF_*` flag (nothing is moved).
    /// Called by the validator only, from [`create`] while the mapping is
    /// still `PROT_NONE` and only under the default task policy, so pages
    /// are still placed by first touch, on an allowed node, and automatic
    /// NUMA balancing no longer scans the mapping. The thread's own policy is
    /// not changed. Never fails the caller: a refusal is the outcome.
    fn bind(&self, nodes: &NodeMask) -> NumaPolicy {
        let no_flags: libc::c_ulong = 0;
        // SAFETY: the range is exactly this live mapping; the kernel only
        // reads `nodes`. Every argument is passed at the width of a
        // register.
        let bound = unsafe {
            libc::syscall(
                libc::SYS_mbind,
                self.base.as_ptr().cast::<libc::c_void>(),
                self.len,
                libc::c_long::from(libc::MPOL_BIND),
                nodes.as_ptr(),
                NODE_MASK_MAXNODE,
                no_flags,
            )
        };
        if bound != 0 {
            return NumaPolicy::of_errno(last_errno());
        }
        NumaPolicy::Applied
    }

    /// [`Self::bind`] over the allowed nodes, whatever the thread's own
    /// policy, as a probe of what this host allows.
    #[cfg(test)]
    pub(super) fn bind_allowed(&self) -> NumaPolicy {
        let mut nodes: NodeMask = [0; NODE_MASK_WORDS];
        match allowed_nodes(&mut nodes) {
            Ok(()) => self.bind(&nodes),
            Err(refused) => refused,
        }
    }
}

/// The calling thread's memory policy mode, flags included, or the errno of
/// the refused query.
fn thread_policy_mode() -> Result<libc::c_int, i32> {
    let mut mode: libc::c_int = 0;
    let (no_maxnode, no_flags): (libc::c_ulong, libc::c_ulong) = (0, 0);
    // SAFETY: only `mode` is written; no node mask and no address are given.
    let queried = unsafe {
        libc::syscall(
            libc::SYS_get_mempolicy,
            &raw mut mode,
            core::ptr::null_mut::<libc::c_ulong>(),
            no_maxnode,
            core::ptr::null_mut::<libc::c_void>(),
            no_flags,
        )
    };
    if queried != 0 {
        return Err(last_errno());
    }
    Ok(mode)
}

/// Told the address and length of a mapping of V or R.
#[cfg(test)]
pub(super) type BoundaryHook = Box<dyn FnMut(usize, usize)>;

#[cfg(test)]
thread_local! {
    /// Called on this thread for each mapping of V or R that is to be
    /// bound, just before the bind: never for one made directly.
    pub(super) static AT_BOUNDARY: std::cell::RefCell<Option<BoundaryHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn at_boundary(map: &Mapping) {
    AT_BOUNDARY.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook(map.base.as_ptr().addr(), map.len);
        }
    });
}
