//! Targets other than Linux with glibc: the feature cannot be enabled and
//! every hook stays off.

use {
    crate::config::{HostConfig, HostError},
    std::sync::Arc,
};

/// Placeholder: never constructed on this target.
pub struct Host(());

impl Host {
    /// Always [`HostError::Unsupported`].
    pub fn new(_config: HostConfig) -> Result<Arc<Self>, HostError> {
        Err(HostError::Unsupported)
    }
}

/// The hook gate: always off on this target.
#[inline(always)]
pub fn enabled() -> bool {
    false
}

/// The configured flag: always off on this target.
#[inline(always)]
pub fn configured() -> bool {
    false
}

/// Whether deshred is wanted: always off on this target.
#[inline(always)]
pub fn deshred_wanted() -> bool {
    false
}
