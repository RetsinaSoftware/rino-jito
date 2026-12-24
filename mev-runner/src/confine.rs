//! What the runner does about its own privileges (design 28.4), before any
//! thread is created and before any module code runs:
//!
//! - it refuses to run while its real, effective or saved user id is 0 (with
//!   a saved id of 0, a module could take the other two back);
//! - it sets `PR_SET_NO_NEW_PRIVS`, which every thread created and every
//!   program executed afterwards inherits and nothing can undo. If the
//!   kernel refuses, the runner does not start.
//!
//! [`shared_uid_warning`] is advice only: the validator decides whose
//! connection it accepts.

use std::io;

/// The user ids of this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uids {
    pub real: libc::uid_t,
    pub effective: libc::uid_t,
    pub saved: libc::uid_t,
}

impl Uids {
    fn current() -> io::Result<Self> {
        let mut uids = Self {
            real: 0,
            effective: 0,
            saved: 0,
        };
        // SAFETY: three writable `uid_t`.
        let rc = unsafe {
            libc::getresuid(
                &raw mut uids.real,
                &raw mut uids.effective,
                &raw mut uids.saved,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uids)
    }

    fn any_root(self) -> bool {
        [self.real, self.effective, self.saved].contains(&0)
    }
}

/// Sets `no_new_privs` on the calling thread, the only one so far.
fn set_no_new_privs() -> io::Result<()> {
    let (one, zero): (libc::c_ulong, libc::c_ulong) = (1, 0);
    // SAFETY: `prctl` with integer arguments only.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Checks the user ids and gives up the ability to gain privileges. Returns
/// the effective user id. On an error the runner must not go on.
pub fn enter() -> Result<libc::uid_t, String> {
    let uids = Uids::current().map_err(|error| format!("cannot read the user ids: {error}"))?;
    if uids.any_root() {
        return Err(format!(
            "refusing to run as root (real uid {}, effective uid {}, saved uid {}): run the \
             runner under a user of its own",
            uids.real, uids.effective, uids.saved
        ));
    }
    set_no_new_privs().map_err(|error| format!("cannot set no_new_privs: {error}"))?;
    Ok(uids.effective)
}

/// The warning for a validator whose user is the runner's, or whose user
/// cannot be told; `None` when the two differ.
pub fn shared_uid_warning(validator: io::Result<libc::uid_t>, own: libc::uid_t) -> Option<String> {
    match validator {
        Ok(uid) if uid == own => Some(format!(
            "warning: the validator runs under this runner's user (uid {own}): the module can \
             reach everything that user can, the validator's files and process included; run the \
             runner under a user of its own"
        )),
        Ok(_) => None,
        Err(error) => Some(format!(
            "warning: cannot read the validator's uid ({error}): not checked that it differs from \
             this runner's uid {own}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_root_real_effective_or_saved_uid_is_refused() {
        let uids = |real, effective, saved| Uids {
            real,
            effective,
            saved,
        };
        assert!(!uids(1001, 1001, 1001).any_root());
        assert!(!uids(1, 2, libc::uid_t::MAX).any_root());
        for root in [
            uids(0, 1001, 1001),
            uids(1001, 0, 1001),
            uids(1001, 1001, 0),
            uids(0, 0, 0),
        ] {
            assert!(root.any_root(), "{root:?}");
        }
    }

    #[test]
    fn only_a_different_validator_uid_gives_no_warning() {
        assert_eq!(shared_uid_warning(Ok(1002), 1001), None);
        let same = shared_uid_warning(Ok(1001), 1001).unwrap();
        assert!(same.contains("this runner's user (uid 1001)"), "{same}");
        let unknown =
            shared_uid_warning(Err(io::Error::from_raw_os_error(libc::EINVAL)), 1001).unwrap();
        assert!(
            unknown.contains("cannot read the validator's uid"),
            "{unknown}"
        );
    }
}
