//! Process exit codes (design 7): 0 Goodbye/SIGTERM, 2 detach, 3 protocol
//! or version mismatch, 4 module load failure.

use mev_api::control::RejectCode;

/// How the runner ends. [`Exit::code`] is the process exit status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// SIGTERM or SIGINT (Goodbye sent if a session was attached), also if
    /// the session ends once the control thread has taken the signal, or
    /// `--help`.
    Clean,
    /// The session ended from the outside: Detach, EOF at a frame boundary,
    /// replaced by a newer generation, `validator_state` detached, Reject
    /// codes 2 to 5, connect failure, a validator that does not answer or
    /// read within its deadline, or a host resource limit while attaching.
    Detached,
    /// Protocol or version mismatch: Reject code 1 or an unassigned code, a
    /// malformed, truncated or out-of-place frame, file descriptors where
    /// none belong, wrong seals, sizes or layout, a ring fault.
    Protocol,
    /// Module load failure, a file `--module-sha256` does not match, ABI
    /// version mismatch, missing symbol, or NULL from `mev_create`.
    Module,
    /// The command line, or a setting this host cannot satisfy (a CPU that
    /// is not allowed), or a process the runner refuses to be: a user id of
    /// 0, or one the kernel refuses `no_new_privs`. Not a session outcome,
    /// so it does not reuse 2 to 4.
    Usage,
}

impl Exit {
    pub const fn code(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Detached => 2,
            Self::Protocol => 3,
            Self::Module => 4,
            Self::Usage => 64,
        }
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Clean),
            2 => Some(Self::Detached),
            3 => Some(Self::Protocol),
            4 => Some(Self::Module),
            64 => Some(Self::Usage),
            _ => None,
        }
    }

    /// The outcome of a Reject. Code 1 and any code the design does not
    /// assign are a protocol mismatch; the others leave the validator's
    /// session untouched and may succeed later.
    pub fn for_reject(code: Option<RejectCode>) -> Self {
        match code {
            Some(RejectCode::ProtocolOrVersion) | None => Self::Protocol,
            Some(
                RejectCode::Credentials
                | RejectCode::RateLimit
                | RejectCode::RetireBacklog
                | RejectCode::ResourceFailure,
            ) => Self::Detached,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_the_design() {
        assert_eq!(Exit::Clean.code(), 0);
        assert_eq!(Exit::Detached.code(), 2);
        assert_eq!(Exit::Protocol.code(), 3);
        assert_eq!(Exit::Module.code(), 4);
        // Usage errors must never look like a session outcome.
        assert!(![0, 2, 3, 4].contains(&Exit::Usage.code()));
        for exit in [
            Exit::Clean,
            Exit::Detached,
            Exit::Protocol,
            Exit::Module,
            Exit::Usage,
        ] {
            assert_eq!(Exit::from_code(exit.code()), Some(exit));
        }
        assert_eq!(Exit::from_code(1), None);
    }

    #[test]
    fn reject_codes_map_to_exit_codes() {
        assert_eq!(
            Exit::for_reject(Some(RejectCode::ProtocolOrVersion)),
            Exit::Protocol
        );
        for code in [
            RejectCode::Credentials,
            RejectCode::RateLimit,
            RejectCode::RetireBacklog,
            RejectCode::ResourceFailure,
        ] {
            assert_eq!(Exit::for_reject(Some(code)), Exit::Detached);
        }
        assert_eq!(Exit::for_reject(None), Exit::Protocol);
    }
}
