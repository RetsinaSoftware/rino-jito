//! `--mev-socket` on a target the host does not support: refused at
//! startup; nothing else exists.

use {
    super::{MevConfig, MevError, PublisherThreads},
    arc_swap::ArcSwap,
    std::sync::{Arc, atomic::AtomicBool},
};

pub struct MevService(());

impl MevService {
    pub fn prepare<I>(
        _config: &MevConfig,
        _threads: &PublisherThreads,
        _bam_url: Arc<ArcSwap<Option<crate::bam_discovery::BamUrl>>>,
        _identity: I,
        _shred_version: u16,
        _exit: Arc<AtomicBool>,
    ) -> Result<Self, MevError> {
        Err(MevError::Unsupported)
    }

    pub fn set_status_source<L, B>(&self, _leader: L, _banks: B) {}

    pub fn start_queries<F>(&self, _bank_forks: F) -> Result<(), MevError> {
        Err(MevError::Unsupported)
    }

    pub fn start_inject<D>(&self, _deps: Option<D>) -> Result<(), MevError> {
        Err(MevError::Unsupported)
    }

    pub fn start_accepting(&self) -> Result<(), MevError> {
        Err(MevError::Unsupported)
    }
}
