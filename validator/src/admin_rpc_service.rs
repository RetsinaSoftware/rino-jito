use {
    crate::shred_receiver_addresses::parse_shred_receiver_addresses,
    agave_event_system::stream_policy::StreamPolicy,
    agave_votor::{
        event::VotorEvent, vote_history::VoteHistory, vote_history_storage::VoteHistoryStorage,
    },
    arc_swap::ArcSwap,
    crossbeam_channel::Sender,
    jsonrpc_core::{BoxFuture, Error, ErrorCode, MetaIoHandler, Metadata, Result},
    jsonrpc_core_client::{RpcChannel, RpcError, transports::ipc},
    jsonrpc_derive::rpc,
    jsonrpc_ipc_server::{
        RequestContext, ServerBuilder, tokio::sync::oneshot::channel as oneshot_channel,
    },
    log::*,
    serde::{Deserialize, Serialize, de::Deserializer},
    solana_clock::{Epoch, Slot},
    solana_core::{
        admin_rpc_post_init::AdminRpcRequestMetadataPostInit,
        bam_discovery::BamUrl,
        banking_stage::{
            BankingControlMsg, BankingStage,
            transaction_scheduler::scheduler_controller::SchedulerConfig,
        },
        consensus::tower_storage::TowerStorage,
        proxy::{
            block_engine_stage::{BlockEngineConfig, BlockEngineStage},
            relayer_stage::{RelayerConfig, RelayerStage},
        },
        repair::repair_service,
        validator::{
            BlockProductionMethod, SchedulerPacing, TransactionStructure, ValidatorStartProgress,
            should_require_vote_history_file,
        },
    },
    solana_geyser_plugin_manager::GeyserPluginManagerRequest,
    solana_gossip::contact_info::{ContactInfo, Protocol, SOCKET_ADDR_UNSPECIFIED},
    solana_keypair::{Keypair, read_keypair_file},
    solana_metrics::{datapoint_info, datapoint_warn},
    solana_pubkey::Pubkey,
    solana_runtime::{bank::VATHealthError, snapshot_controller::SnapshotController},
    solana_signer::Signer,
    solana_turbine::ShredReceiverAddresses,
    solana_validator_exit::Exit,
    std::{
        collections::{HashMap, HashSet},
        env, error,
        fmt::{self, Display},
        net::{IpAddr, SocketAddr},
        num::NonZeroUsize,
        path::{Path, PathBuf},
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, Builder},
        time::{Duration, Instant, SystemTime},
    },
    tokio::runtime::Runtime,
};

#[derive(Clone)]
pub struct AdminRpcRequestMetadata {
    pub rpc_addr: Option<SocketAddr>,
    pub start_time: SystemTime,
    pub start_progress: Arc<RwLock<ValidatorStartProgress>>,
    pub validator_exit: Arc<RwLock<Exit>>,
    pub validator_exit_backpressure: HashMap<String, Arc<AtomicBool>>,
    pub authorized_voter_keypairs: Arc<RwLock<Vec<Arc<Keypair>>>>,
    pub tower_storage: Arc<dyn TowerStorage>,
    pub vote_history_storage: Arc<dyn VoteHistoryStorage>,
    pub staked_nodes_overrides: Arc<RwLock<HashMap<Pubkey, u64>>>,
    pub post_init: Arc<RwLock<Option<AdminRpcRequestMetadataPostInit>>>,
    pub rpc_to_plugin_manager_sender: Option<Sender<GeyserPluginManagerRequest>>,
    pub enable_scheduler_bindings: bool,
    pub bam_url: Arc<ArcSwap<Option<BamUrl>>>,
    /// This validator was started with the MEV feature (`--mev-socket`),
    /// which excludes BAM (design 30). Known from before the host is
    /// installed and while it stops.
    pub mev_configured: bool,
    /// This validator was started with `--mev-inject`, required for arming
    /// `MevGate` via `setMevGate` at runtime.
    pub mev_inject_configured: bool,
}

impl Metadata for AdminRpcRequestMetadata {}

/// `setMevGate` enabling the market gate without `--mev-inject` at startup.
const SET_MEV_GATE_WITHOUT_INJECT: &str =
    "cannot enable MEV market gate: validator was not started with --mev-inject";

/// `setMevGate` enabling the market gate while BAM is configured/active.
const SET_MEV_GATE_WITH_BAM: &str =
    "cannot enable MEV market gate while BAM is configured/active (--bam-url)";

/// `setBamUrl` with a URL while the MEV feature is configured (design 30).
const SET_BAM_URL_WITH_MEV: &str = "BAM conflicts with the MEV feature (--mev-socket): MEV and \
                                    BAM exclude each other, choose one; clearing the BAM URL is \
                                    allowed";

/// `setBamUrl` with a URL while both the MEV feature and external scheduler
/// bindings exclude BAM: one error names both.
const SET_BAM_URL_WITH_MEV_AND_BINDINGS: &str =
    "BAM conflicts with the MEV feature (--mev-socket) and with external scheduler bindings \
     (--enable-scheduler-bindings). Disable both options and restart to set a BAM URL. Clearing \
     the BAM URL is allowed.";

impl AdminRpcRequestMetadata {
    fn with_post_init<F, R>(&self, func: F) -> Result<R>
    where
        F: FnOnce(&AdminRpcRequestMetadataPostInit) -> Result<R>,
    {
        if let Some(post_init) = self.post_init.read().unwrap().as_ref() {
            func(post_init)
        } else {
            Err(jsonrpc_core::error::Error::invalid_params(
                "Retry once validator start up is complete",
            ))
        }
    }

    fn snapshot_controller(&self) -> Option<Arc<SnapshotController>> {
        self.with_post_init(|post_init| Ok(post_init.snapshot_controller.clone()))
            .map_err(|_| {
                // The error from with_post_init is not relevant, as it is meant for RPC callers
                warn!("snapshot_controller unavailable, shutting down without taking snapshot");
            })
            .ok()
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AdminRpcContactInfo {
    pub id: String,
    pub gossip: SocketAddr,
    pub tvu: SocketAddr,
    pub serve_repair_quic: SocketAddr,
    pub tpu: SocketAddr,
    pub tpu_quic: Option<SocketAddr>,
    pub tpu_forwards: SocketAddr,
    pub tpu_vote: SocketAddr,
    pub rpc: SocketAddr,
    pub rpc_pubsub: SocketAddr,
    pub serve_repair: SocketAddr,
    pub last_updated_timestamp: u64,
    pub shred_version: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AdminRpcRepairWhitelist {
    pub whitelist: Vec<Pubkey>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AdminRpcValidatorAdmissionTicketStatus {
    pub vote_account: Pubkey,
    pub voting_enabled: bool,
    pub current_epoch: Epoch,
    pub in_current_epoch_vat: bool,
    pub current_epoch_vote_account_stake: u64,
    pub current_epoch_vote_accounts: usize,
    pub next_epoch_vat_failure_reason: Option<VATHealthError>,
}

impl From<ContactInfo> for AdminRpcContactInfo {
    fn from(node: ContactInfo) -> Self {
        macro_rules! unwrap_socket {
            ($name:ident) => {
                node.$name().unwrap_or(SOCKET_ADDR_UNSPECIFIED)
            };
            ($name:ident, $protocol:expr) => {
                node.$name($protocol).unwrap_or(SOCKET_ADDR_UNSPECIFIED)
            };
        }
        Self {
            id: node.pubkey().to_string(),
            last_updated_timestamp: node.wallclock(),
            gossip: unwrap_socket!(gossip),
            tvu: unwrap_socket!(tvu, Protocol::UDP),
            serve_repair_quic: unwrap_socket!(serve_repair, Protocol::QUIC),
            tpu: unwrap_socket!(tpu, Protocol::UDP),
            tpu_quic: node.tpu(Protocol::QUIC),
            tpu_forwards: unwrap_socket!(tpu_forwards, Protocol::UDP),
            tpu_vote: unwrap_socket!(tpu_vote, Protocol::UDP),
            rpc: unwrap_socket!(rpc),
            rpc_pubsub: unwrap_socket!(rpc_pubsub),
            serve_repair: unwrap_socket!(serve_repair, Protocol::UDP),
            shred_version: node.shred_version(),
            version: Some(node.version().as_detailed_string()),
        }
    }
}

impl Display for AdminRpcContactInfo {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Identity: {}", self.id)?;
        writeln!(f, "Gossip: {}", self.gossip)?;
        writeln!(f, "TVU: {}", self.tvu)?;
        writeln!(f, "TPU: {}", self.tpu)?;
        if let Some(tpu_quic) = self.tpu_quic {
            writeln!(f, "TPU QUIC: {tpu_quic}")?;
        }
        writeln!(f, "TPU Forwards: {}", self.tpu_forwards)?;
        writeln!(f, "TPU Votes: {}", self.tpu_vote)?;
        writeln!(f, "RPC: {}", self.rpc)?;
        writeln!(f, "RPC Pubsub: {}", self.rpc_pubsub)?;
        writeln!(f, "Serve Repair: {}", self.serve_repair)?;
        writeln!(f, "Last Updated Timestamp: {}", self.last_updated_timestamp)?;
        writeln!(f, "Shred Version: {}", self.shred_version)
    }
}
impl solana_cli_output::VerboseDisplay for AdminRpcContactInfo {}
impl solana_cli_output::QuietDisplay for AdminRpcContactInfo {}

impl Display for AdminRpcRepairWhitelist {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Repair whitelist: {:?}", self.whitelist)
    }
}
impl solana_cli_output::VerboseDisplay for AdminRpcRepairWhitelist {}
impl solana_cli_output::QuietDisplay for AdminRpcRepairWhitelist {}

#[rpc]
pub trait AdminRpc {
    type Metadata;

    /// Initiates validator exit; exit is asynchronous so the validator
    /// will almost certainly still be running when this method returns
    #[rpc(meta, name = "exit")]
    fn exit(&self, meta: Self::Metadata) -> Result<()>;

    /// Return the process id (pid)
    #[rpc(meta, name = "pid")]
    fn pid(&self, meta: Self::Metadata) -> Result<u32>;

    #[rpc(meta, name = "reloadPlugin")]
    fn reload_plugin(
        &self,
        meta: Self::Metadata,
        name: String,
        config_file: String,
    ) -> BoxFuture<Result<()>>;

    #[rpc(meta, name = "unloadPlugin")]
    fn unload_plugin(&self, meta: Self::Metadata, name: String) -> BoxFuture<Result<()>>;

    #[rpc(meta, name = "loadPlugin")]
    fn load_plugin(&self, meta: Self::Metadata, config_file: String) -> BoxFuture<Result<String>>;

    #[rpc(meta, name = "listPlugins")]
    fn list_plugins(&self, meta: Self::Metadata) -> BoxFuture<Result<Vec<String>>>;

    #[rpc(meta, name = "rpcAddress")]
    fn rpc_addr(&self, meta: Self::Metadata) -> Result<Option<SocketAddr>>;

    #[rpc(name = "setLogFilter")]
    fn set_log_filter(&self, filter: String) -> Result<()>;

    #[rpc(meta, name = "setEventFilter")]
    fn set_event_filter(&self, meta: Self::Metadata, filter: String) -> Result<()>;

    #[rpc(meta, name = "startTime")]
    fn start_time(&self, meta: Self::Metadata) -> Result<SystemTime>;

    #[rpc(meta, name = "startProgress")]
    fn start_progress(&self, meta: Self::Metadata) -> Result<ValidatorStartProgress>;

    #[rpc(meta, name = "addAuthorizedVoter")]
    fn add_authorized_voter(&self, meta: Self::Metadata, keypair_file: String) -> Result<()>;

    #[rpc(meta, name = "addAuthorizedVoterFromBytes")]
    fn add_authorized_voter_from_bytes(&self, meta: Self::Metadata, keypair: Vec<u8>)
    -> Result<()>;

    #[rpc(meta, name = "removeAllAuthorizedVoters")]
    fn remove_all_authorized_voters(&self, meta: Self::Metadata) -> Result<()>;

    #[rpc(meta, name = "setIdentity")]
    fn set_identity(
        &self,
        meta: Self::Metadata,
        keypair_file: String,
        require_tower: bool,
        require_vote_history: bool,
    ) -> Result<()>;

    #[rpc(meta, name = "setIdentityFromBytes")]
    fn set_identity_from_bytes(
        &self,
        meta: Self::Metadata,
        identity_keypair: Vec<u8>,
        require_tower: bool,
        require_vote_history: bool,
    ) -> Result<()>;

    #[rpc(meta, name = "setStakedNodesOverrides")]
    fn set_staked_nodes_overrides(&self, meta: Self::Metadata, path: String) -> Result<()>;

    #[rpc(meta, name = "contactInfo")]
    fn contact_info(&self, meta: Self::Metadata) -> Result<AdminRpcContactInfo>;

    #[rpc(meta, name = "validatorAdmissionTicketStatus")]
    fn vat_status(&self, meta: Self::Metadata) -> Result<AdminRpcValidatorAdmissionTicketStatus>;

    #[rpc(meta, name = "selectActiveInterface")]
    fn select_active_interface(&self, meta: Self::Metadata, interface: IpAddr) -> Result<()>;

    #[rpc(meta, name = "repairShredFromPeer")]
    fn repair_shred_from_peer(
        &self,
        meta: Self::Metadata,
        pubkey: Pubkey,
        slot: u64,
        shred_index: u64,
    ) -> Result<()>;

    #[rpc(meta, name = "repairWhitelist")]
    fn repair_whitelist(&self, meta: Self::Metadata) -> Result<AdminRpcRepairWhitelist>;

    #[rpc(meta, name = "setRepairWhitelist")]
    fn set_repair_whitelist(&self, meta: Self::Metadata, whitelist: Vec<Pubkey>) -> Result<()>;

    #[rpc(meta, name = "setPublicTpuAddress")]
    fn set_public_tpu_address(
        &self,
        meta: Self::Metadata,
        public_tpu_addr: SocketAddr,
    ) -> Result<()>;

    #[rpc(meta, name = "setPublicTpuForwardsAddress")]
    fn set_public_tpu_forwards_address(
        &self,
        meta: Self::Metadata,
        public_tpu_forwards_addr: SocketAddr,
    ) -> Result<()>;

    #[rpc(meta, name = "setPublicTvuAddress")]
    fn set_public_tvu_address(
        &self,
        meta: Self::Metadata,
        public_tvu_addr: SocketAddr,
    ) -> Result<()>;

    #[rpc(meta, name = "manageBlockProduction")]
    fn manage_block_production(
        &self,
        meta: Self::Metadata,
        block_production_method: BlockProductionMethod,
        transaction_struct: TransactionStructure,
        num_workers: NonZeroUsize,
        scheduler_pacing: SchedulerPacing,
    ) -> Result<()>;

    #[rpc(meta, name = "isGeneratingSnapshots")]
    fn is_generating_snapshots(&self, meta: Self::Metadata) -> Result<bool>;

    #[rpc(meta, name = "blockstorePurge")]
    fn blockstore_purge(&self, meta: Self::Metadata, maximum_purge_slot: Slot) -> Result<()>;

    #[rpc(meta, name = "setBlockEngineConfig")]
    fn set_block_engine_config(
        &self,
        meta: Self::Metadata,
        block_engine_url: String,
        disable_block_engine_autoconfig: bool,
        trust_packets: bool,
    ) -> Result<()>;

    #[rpc(meta, name = "setBamUrl")]
    fn set_bam_url(
        &self,
        meta: Self::Metadata,
        bam_url: Option<String>,
        direct: Option<bool>,
    ) -> Result<()>;

    /// State of the MEV host; `configured: false` while no host is
    /// installed. `bamExcluded` is also true while this validator was
    /// started with MEV (design 30), installed host or not.
    #[rpc(meta, name = "mevStatus")]
    fn mev_status(&self, meta: Self::Metadata) -> Result<solana_core::mev::MevAdminStatus>;

    /// Requests detach of the MEV runner whose session is installed, if any,
    /// including one `mevStatus` does not report attached yet.
    #[rpc(name = "mevDetach")]
    fn mev_detach(&self) -> Result<solana_core::mev::MevAdminDetach>;

    /// Reads the live WP7 bounded market-gate configuration and status.
    #[rpc(meta, name = "getMevGate")]
    fn get_mev_gate(&self, meta: Self::Metadata) -> Result<solana_core::mev::MevGateStatus>;

    /// Atomically updates the live WP7 bounded market-gate configuration
    /// without restarting the validator. Refuses enablement (`wait_us > 0` or
    /// `batch_split == true`) if `--mev-inject` was not passed at startup or if
    /// BAM is configured/active.
    #[rpc(meta, name = "setMevGate")]
    fn set_mev_gate(
        &self,
        meta: Self::Metadata,
        update: solana_core::mev::MevGateUpdate,
    ) -> Result<solana_core::mev::MevGateStatus>;

    #[rpc(meta, name = "setRelayerConfig")]
    fn set_relayer_config(
        &self,
        meta: Self::Metadata,
        relayer_url: String,
        expected_heartbeat_interval_ms: u64,
        max_failed_heartbeats: u64,
    ) -> Result<()>;

    #[rpc(meta, name = "setShredReceiverAddress")]
    fn set_shred_receiver_address(&self, meta: Self::Metadata, addr: String) -> Result<()>;

    #[rpc(meta, name = "setShredRetransmitReceiverAddress")]
    fn set_shred_retransmit_receiver_address(
        &self,
        meta: Self::Metadata,
        addr: String,
    ) -> Result<()>;
}

pub struct AdminRpcImpl;
impl AdminRpc for AdminRpcImpl {
    type Metadata = AdminRpcRequestMetadata;

    fn exit(&self, meta: Self::Metadata) -> Result<()> {
        debug!("exit admin rpc request received");

        thread::Builder::new()
            .name("solProcessExit".into())
            .spawn(move || {
                let start_time = Instant::now();

                // Trigger a fastboot snapshot before exiting
                if let Some(snapshot_controller) = meta.snapshot_controller() {
                    let latest_snapshot_slot = snapshot_controller.latest_bank_snapshot_slot();

                    info!("Requesting fastboot snapshot before exit");
                    snapshot_controller.request_fastboot_snapshot();

                    // Wait up to 5s for a snapshot to finish. This should allow time for the
                    // fastboot snapshot to complete without stalling exit indefinitely.
                    // The timeout will be hit in the event new roots are not being created.
                    let timeout = Duration::from_secs(5);
                    while snapshot_controller.latest_bank_snapshot_slot() == latest_snapshot_slot {
                        if start_time.elapsed() > timeout {
                            warn!("Timeout waiting for snapshot to complete");
                            datapoint_warn!(
                                "admin-rpc-snapshot-timeout",
                                ("timeout_us", start_time.elapsed().as_micros(), i64)
                            );
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                    info!(
                        "Requesting fastboot snapshot before exit... Done in {:?}",
                        start_time.elapsed()
                    );
                }

                // Delay exit signal until this RPC request completes, otherwise the caller of `exit` might
                // receive a confusing error as the validator shuts down before a response is sent back.
                // If elapsed time has already taken 100ms, there is no need for further delay
                if start_time.elapsed().as_millis() < 100 {
                    thread::sleep(Duration::from_millis(100));
                }

                info!("Validator exit requested");
                meta.validator_exit.write().unwrap().exit();

                // `post_init` holds references to state that is referenced by
                // other validator threads. To enable graceful shutdown,
                // `drop()` those additional references now.
                let post_init = meta.post_init.write().unwrap().take();
                // But `BankForks` must be handled specially. `BankForks` holds
                // banks which hold an `Arc<Accounts>`. Depending on factors
                // such as cluster state, AccountsDb may take a while to
                // `drop()`. So, grab and hold a `BankForks` reference in this
                // thread to ensure other validator threads do not hold the
                // final reference and thus get stuck performing the `drop()`.
                let _bank_forks = post_init
                    .as_ref()
                    .map(|post_init| post_init.bank_forks.clone());
                drop(post_init);

                if !meta.validator_exit_backpressure.is_empty() {
                    let service_names = meta.validator_exit_backpressure.keys();
                    info!("Wait for these services to complete: {service_names:?}");
                    loop {
                        // The initial sleep is a grace period to allow the services to raise their
                        // backpressure flags.
                        // Subsequent sleeps are to throttle how often we check and log.
                        thread::sleep(Duration::from_secs(1));

                        let mut any_flags_raised = false;
                        for (name, flag) in meta.validator_exit_backpressure.iter() {
                            let is_flag_raised = flag.load(Ordering::Relaxed);
                            if is_flag_raised {
                                info!("{name}'s exit backpressure flag is raised");
                                any_flags_raised = true;
                            }
                        }
                        if !any_flags_raised {
                            break;
                        }
                    }
                    info!("All services have completed");
                }

                // The main thread should exit before `sleep()` elapses, and the
                // main thread exiting causes termination of the entire process.
                //
                // Exit after the `sleep()` just incase the process is still
                // alive
                const DEFAULT_EXIT_TIMEOUT_SECS: u64 = 5;
                thread::sleep(Duration::from_secs(
                    env::var("SOLANA_VALIDATOR_EXIT_TIMEOUT")
                        .ok()
                        .and_then(|x| x.parse().ok())
                        .unwrap_or(DEFAULT_EXIT_TIMEOUT_SECS),
                ));
                error!("Validator exit timed out");
                std::process::exit(0);
            })
            .unwrap();

        Ok(())
    }

    fn pid(&self, _meta: Self::Metadata) -> Result<u32> {
        Ok(std::process::id())
    }

    fn reload_plugin(
        &self,
        meta: Self::Metadata,
        name: String,
        config_file: String,
    ) -> BoxFuture<Result<()>> {
        Box::pin(async move {
            // Construct channel for plugin to respond to this particular rpc request instance
            let (response_sender, response_receiver) = oneshot_channel();

            // Send request to plugin manager if there is a geyser service
            if let Some(ref rpc_to_manager_sender) = meta.rpc_to_plugin_manager_sender {
                rpc_to_manager_sender
                    .send(GeyserPluginManagerRequest::ReloadPlugin {
                        name,
                        config_file,
                        response_sender,
                    })
                    .expect("GeyerPluginService should never drop request receiver");
            } else {
                return Err(jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "No geyser plugin service".to_string(),
                    data: None,
                });
            }

            // Await response from plugin manager
            response_receiver
                .await
                .expect("GeyerPluginService's oneshot sender shouldn't drop early")
        })
    }

    fn load_plugin(&self, meta: Self::Metadata, config_file: String) -> BoxFuture<Result<String>> {
        Box::pin(async move {
            // Construct channel for plugin to respond to this particular rpc request instance
            let (response_sender, response_receiver) = oneshot_channel();

            // Send request to plugin manager if there is a geyser service
            if let Some(ref rpc_to_manager_sender) = meta.rpc_to_plugin_manager_sender {
                rpc_to_manager_sender
                    .send(GeyserPluginManagerRequest::LoadPlugin {
                        config_file,
                        response_sender,
                    })
                    .expect("GeyerPluginService should never drop request receiver");
            } else {
                return Err(jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "No geyser plugin service".to_string(),
                    data: None,
                });
            }

            // Await response from plugin manager
            response_receiver
                .await
                .expect("GeyerPluginService's oneshot sender shouldn't drop early")
        })
    }

    fn unload_plugin(&self, meta: Self::Metadata, name: String) -> BoxFuture<Result<()>> {
        Box::pin(async move {
            // Construct channel for plugin to respond to this particular rpc request instance
            let (response_sender, response_receiver) = oneshot_channel();

            // Send request to plugin manager if there is a geyser service
            if let Some(ref rpc_to_manager_sender) = meta.rpc_to_plugin_manager_sender {
                rpc_to_manager_sender
                    .send(GeyserPluginManagerRequest::UnloadPlugin {
                        name,
                        response_sender,
                    })
                    .expect("GeyerPluginService should never drop request receiver");
            } else {
                return Err(jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "No geyser plugin service".to_string(),
                    data: None,
                });
            }

            // Await response from plugin manager
            response_receiver
                .await
                .expect("GeyerPluginService's oneshot sender shouldn't drop early")
        })
    }

    fn list_plugins(&self, meta: Self::Metadata) -> BoxFuture<Result<Vec<String>>> {
        Box::pin(async move {
            // Construct channel for plugin to respond to this particular rpc request instance
            let (response_sender, response_receiver) = oneshot_channel();

            // Send request to plugin manager
            if let Some(ref rpc_to_manager_sender) = meta.rpc_to_plugin_manager_sender {
                rpc_to_manager_sender
                    .send(GeyserPluginManagerRequest::ListPlugins { response_sender })
                    .expect("GeyerPluginService should never drop request receiver");
            } else {
                return Err(jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "No geyser plugin service".to_string(),
                    data: None,
                });
            }

            // Await response from plugin manager
            response_receiver
                .await
                .expect("GeyerPluginService's oneshot sender shouldn't drop early")
        })
    }

    fn rpc_addr(&self, meta: Self::Metadata) -> Result<Option<SocketAddr>> {
        debug!("rpc_addr admin rpc request received");
        Ok(meta.rpc_addr)
    }

    fn set_log_filter(&self, filter: String) -> Result<()> {
        debug!("set_log_filter admin rpc request received");
        agave_logger::setup_with(&filter);
        Ok(())
    }

    fn set_event_filter(&self, meta: Self::Metadata, filter: String) -> Result<()> {
        let stream_policy = filter
            .parse::<StreamPolicy>()
            .map_err(|err| jsonrpc_core::Error::invalid_params(err.to_string()))?;
        meta.with_post_init(|post_init| {
            post_init.event_system.set_stream_policy(stream_policy);
            Ok(())
        })
    }

    fn start_time(&self, meta: Self::Metadata) -> Result<SystemTime> {
        debug!("start_time admin rpc request received");
        Ok(meta.start_time)
    }

    fn start_progress(&self, meta: Self::Metadata) -> Result<ValidatorStartProgress> {
        debug!("start_progress admin rpc request received");
        Ok(*meta.start_progress.read().unwrap())
    }

    fn add_authorized_voter(&self, meta: Self::Metadata, keypair_file: String) -> Result<()> {
        debug!("add_authorized_voter request received");

        let authorized_voter = read_keypair_file(keypair_file)
            .map_err(|err| jsonrpc_core::error::Error::invalid_params(format!("{err}")))?;

        AdminRpcImpl::add_authorized_voter_keypair(meta, authorized_voter)
    }

    fn add_authorized_voter_from_bytes(
        &self,
        meta: Self::Metadata,
        keypair: Vec<u8>,
    ) -> Result<()> {
        debug!("add_authorized_voter_from_bytes request received");

        let authorized_voter = Keypair::try_from(keypair.as_ref()).map_err(|err| {
            jsonrpc_core::error::Error::invalid_params(format!(
                "Failed to read authorized voter keypair from provided byte array: {err}"
            ))
        })?;

        AdminRpcImpl::add_authorized_voter_keypair(meta, authorized_voter)
    }

    fn remove_all_authorized_voters(&self, meta: Self::Metadata) -> Result<()> {
        debug!("remove_all_authorized_voters received");
        meta.authorized_voter_keypairs.write().unwrap().clear();
        Ok(())
    }

    fn set_block_engine_config(
        &self,
        meta: Self::Metadata,
        block_engine_url: String,
        disable_block_engine_autoconfig: bool,
        trust_packets: bool,
    ) -> Result<()> {
        debug!("set_block_engine_config request received");
        let config = BlockEngineConfig {
            block_engine_url,
            disable_block_engine_autoconfig,
            trust_packets,
        };
        // Detailed log messages are printed inside validate function
        if !BlockEngineStage::is_valid_block_engine_config(&config) {
            return Err(jsonrpc_core::error::Error::invalid_params(
                "failed to set block engine config. see logs for details.",
            ));
        }
        meta.with_post_init(|post_init| {
            post_init.block_engine_config.store(Arc::new(config));
            Ok(())
        })
    }

    fn mev_status(&self, meta: Self::Metadata) -> Result<solana_core::mev::MevAdminStatus> {
        debug!("mev_status admin rpc request received");
        let mut status = solana_core::mev::admin_status();
        // Design 30: `setBamUrl` refuses a URL by this validator's MEV
        // configuration too, from before the host is installed and after
        // it is removed.
        status.bam_excluded |= meta.mev_configured;
        Ok(status)
    }

    fn mev_detach(&self) -> Result<solana_core::mev::MevAdminDetach> {
        debug!("mev_detach admin rpc request received");
        Ok(solana_core::mev::admin_detach())
    }

    fn get_mev_gate(&self, meta: Self::Metadata) -> Result<solana_core::mev::MevGateStatus> {
        debug!("get_mev_gate admin rpc request received");
        let bam_active = meta.bam_url.load().is_some();
        Ok(solana_core::mev::global_gate().status(meta.mev_inject_configured, bam_active))
    }

    fn set_mev_gate(
        &self,
        meta: Self::Metadata,
        update: solana_core::mev::MevGateUpdate,
    ) -> Result<solana_core::mev::MevGateStatus> {
        debug!("set_mev_gate admin rpc request received: {update:?}");
        let gate = solana_core::mev::global_gate();
        let candidate = gate.config().apply_update(&update);
        let bam_active = meta.bam_url.load().is_some();
        if candidate.is_armed() {
            if bam_active {
                return Err(Error::invalid_params(SET_MEV_GATE_WITH_BAM));
            }
            if !meta.mev_inject_configured {
                return Err(Error::invalid_params(SET_MEV_GATE_WITHOUT_INJECT));
            }
        }
        let applied = gate.set_config(candidate);
        info!(
            "admin rpc setMevGate applied: wait_us={} decision_wait_us={} batch_split={} \
             slot_budget_us={} min_slot_remaining_ms={} dry_run={}",
            applied.wait_us,
            applied.decision_wait_us,
            applied.batch_split,
            applied.slot_budget_us,
            applied.min_slot_remaining_ms,
            applied.dry_run,
        );
        Ok(gate.status(meta.mev_inject_configured, bam_active))
    }

    fn set_bam_url(
        &self,
        meta: Self::Metadata,
        bam_url: Option<String>,
        direct: Option<bool>,
    ) -> Result<()> {
        let non_empty_bam_url = bam_url.as_deref().is_some_and(|url| !url.trim().is_empty());

        // Reject a conflicting URL before parsing it.
        if meta.enable_scheduler_bindings && non_empty_bam_url {
            // Refused either way: the installed host is read only to name
            // every blocker. `store_bam_url` below decides for the rest.
            let message = if meta.mev_configured || solana_core::mev::host_installed() {
                SET_BAM_URL_WITH_MEV_AND_BINDINGS
            } else {
                "BAM conflicts with external scheduler bindings"
            };
            return Err(Error::invalid_params(message));
        }

        // Design 30: this validator's MEV configuration, and any MEV host
        // installed in this process (checked with the store below).
        if meta.mev_configured && non_empty_bam_url {
            return Err(Error::invalid_params(SET_BAM_URL_WITH_MEV));
        }

        let bam_url =
            crate::commands::bam::parse_bam_config(bam_url.as_deref(), direct.unwrap_or_default())
                .map_err(|err| Error::invalid_params(err.to_string()))?;

        if !solana_core::mev::store_bam_url(&meta.bam_url, bam_url) {
            return Err(Error::invalid_params(SET_BAM_URL_WITH_MEV));
        }
        Ok(())
    }

    fn set_identity(
        &self,
        meta: Self::Metadata,
        keypair_file: String,
        _require_tower: bool,
        require_vote_history: bool,
    ) -> Result<()> {
        debug!("set_identity request received");

        let identity_keypair = read_keypair_file(&keypair_file).map_err(|err| {
            jsonrpc_core::error::Error::invalid_params(format!(
                "Failed to read identity keypair from {keypair_file}: {err}"
            ))
        })?;

        AdminRpcImpl::set_identity_keypair(meta, identity_keypair, require_vote_history)
    }

    fn set_identity_from_bytes(
        &self,
        meta: Self::Metadata,
        identity_keypair: Vec<u8>,
        _require_tower: bool,
        require_vote_history: bool,
    ) -> Result<()> {
        debug!("set_identity_from_bytes request received");

        let identity_keypair = Keypair::try_from(identity_keypair.as_ref()).map_err(|err| {
            jsonrpc_core::error::Error::invalid_params(format!(
                "Failed to read identity keypair from provided byte array: {err}"
            ))
        })?;

        AdminRpcImpl::set_identity_keypair(meta, identity_keypair, require_vote_history)
    }

    fn set_relayer_config(
        &self,
        meta: Self::Metadata,
        relayer_url: String,
        expected_heartbeat_interval_ms: u64,
        max_failed_heartbeats: u64,
    ) -> Result<()> {
        debug!("set_relayer_config request received");
        let expected_heartbeat_interval = Duration::from_millis(expected_heartbeat_interval_ms);
        let oldest_allowed_heartbeat =
            Duration::from_millis(max_failed_heartbeats * expected_heartbeat_interval_ms);
        let config = RelayerConfig {
            relayer_url,
            expected_heartbeat_interval,
            oldest_allowed_heartbeat,
        };
        // Detailed log messages are printed inside validate function
        if !RelayerStage::is_valid_relayer_config(&config) {
            return Err(jsonrpc_core::error::Error::invalid_params(
                "failed to set relayer config. see logs for details.",
            ));
        }
        meta.with_post_init(|post_init| {
            post_init.relayer_config.store(Arc::new(config));
            Ok(())
        })
    }

    fn set_shred_receiver_address(&self, meta: Self::Metadata, addr: String) -> Result<()> {
        AdminRpcImpl::set_shred_receiver_addresses(meta, &addr, "shred receiver", |post_init| {
            &post_init.shred_receiver_addresses
        })
    }

    fn set_shred_retransmit_receiver_address(
        &self,
        meta: Self::Metadata,
        addr: String,
    ) -> Result<()> {
        AdminRpcImpl::set_shred_receiver_addresses(
            meta,
            &addr,
            "shred retransmit receiver",
            |post_init| &post_init.shred_retransmit_receiver_addresses,
        )
    }

    fn set_staked_nodes_overrides(&self, meta: Self::Metadata, path: String) -> Result<()> {
        let loaded_config = load_staked_nodes_overrides(&path)
            .map_err(|err| {
                error!("Failed to load staked nodes overrides from {path}: {err}");
                jsonrpc_core::error::Error::internal_error()
            })?
            .staked_map_id;
        let mut write_staked_nodes = meta.staked_nodes_overrides.write().unwrap();
        write_staked_nodes.clear();
        write_staked_nodes.extend(loaded_config);
        info!("Staked nodes overrides loaded from {path}");
        debug!("overrides map: {write_staked_nodes:?}");
        Ok(())
    }

    fn contact_info(&self, meta: Self::Metadata) -> Result<AdminRpcContactInfo> {
        meta.with_post_init(|post_init| Ok(post_init.cluster_info.my_contact_info().into()))
    }

    fn vat_status(&self, meta: Self::Metadata) -> Result<AdminRpcValidatorAdmissionTicketStatus> {
        debug!("vat_status request received");
        meta.with_post_init(|post_init| {
            let bank = post_init.bank_forks.read().unwrap().root_bank();
            let current_epoch = bank.epoch();
            let epoch_vote_accounts = bank
                .epoch_vote_accounts(current_epoch)
                .ok_or_else(jsonrpc_core::Error::internal_error)?;
            let current_epoch_vote_account_stake = epoch_vote_accounts
                .get(&post_init.vote_account)
                .map(|(stake, _vote_account)| *stake)
                .unwrap_or_default();
            let in_current_epoch_vote_accounts =
                epoch_vote_accounts.contains_key(&post_init.vote_account);

            let next_epoch_vat_failure_reason = bank
                .get_vat_health_for_next_epoch(&post_init.vote_account)
                .err();

            let voting_enabled = !meta.authorized_voter_keypairs.read().unwrap().is_empty();
            Ok(AdminRpcValidatorAdmissionTicketStatus {
                vote_account: post_init.vote_account,
                voting_enabled,
                current_epoch,
                in_current_epoch_vat: in_current_epoch_vote_accounts,
                current_epoch_vote_account_stake,
                current_epoch_vote_accounts: epoch_vote_accounts.len(),
                next_epoch_vat_failure_reason,
            })
        })
    }

    fn select_active_interface(&self, meta: Self::Metadata, interface: IpAddr) -> Result<()> {
        debug!("select_active_interface received: {interface}");
        meta.with_post_init(|post_init| {
            let node = post_init.node.as_ref().ok_or_else(|| {
                jsonrpc_core::Error::invalid_params("`Node` not initialized in post_init")
            })?;

            node.switch_active_interface(interface, &post_init.cluster_info)
                .map_err(|e| {
                    jsonrpc_core::Error::invalid_params(format!(
                        "Switching failed due to error {e}"
                    ))
                })?;
            info!("Switched primary interface to {interface}");
            Ok(())
        })
    }

    fn repair_shred_from_peer(
        &self,
        meta: Self::Metadata,
        pubkey: Pubkey,
        slot: u64,
        shred_index: u64,
    ) -> Result<()> {
        debug!("repair_shred_from_peer request received");

        meta.with_post_init(|post_init| {
            let sent = repair_service::RepairService::request_repair_for_shred_from_peer(
                post_init.cluster_info.clone(),
                pubkey,
                slot,
                shred_index,
                &post_init.repair_socket,
                post_init.outstanding_repair_requests.clone(),
            );
            if sent {
                Ok(())
            } else {
                Err(jsonrpc_core::error::Error::invalid_params(format!(
                    "No valid repair socket found for {pubkey}"
                )))
            }
        })
    }

    fn repair_whitelist(&self, meta: Self::Metadata) -> Result<AdminRpcRepairWhitelist> {
        debug!("repair_whitelist request received");

        meta.with_post_init(|post_init| {
            let whitelist: Vec<_> = post_init
                .repair_whitelist
                .read()
                .unwrap()
                .iter()
                .copied()
                .collect();
            Ok(AdminRpcRepairWhitelist { whitelist })
        })
    }

    fn set_repair_whitelist(&self, meta: Self::Metadata, whitelist: Vec<Pubkey>) -> Result<()> {
        debug!("set_repair_whitelist request received");

        let whitelist: HashSet<Pubkey> = whitelist.into_iter().collect();
        meta.with_post_init(|post_init| {
            *post_init.repair_whitelist.write().unwrap() = whitelist;
            warn!(
                "Repair whitelist set to {:?}",
                post_init.repair_whitelist.read().unwrap()
            );
            Ok(())
        })
    }

    fn set_public_tpu_address(
        &self,
        meta: Self::Metadata,
        public_tpu_addr: SocketAddr,
    ) -> Result<()> {
        debug!("set_public_tpu_address rpc request received: {public_tpu_addr}");

        meta.with_post_init(|post_init| {
            post_init
                .cluster_info
                .my_contact_info()
                .tpu(Protocol::QUIC)
                .ok_or_else(|| {
                    error!(
                        "The public TPU QUIC address isn't being published. The node is likely in \
                         repair mode. See help for --restricted-repair-only-mode for more \
                         information."
                    );
                    jsonrpc_core::error::Error::internal_error()
                })?;
            post_init
                .cluster_info
                .set_tpu_quic(public_tpu_addr)
                .map_err(|err| {
                    error!("Failed to set public TPU QUIC address to {public_tpu_addr}: {err}");
                    jsonrpc_core::error::Error::internal_error()
                })?;
            let my_contact_info = post_init.cluster_info.my_contact_info();
            warn!(
                "Public TPU addresses set to {:?} (quic)",
                my_contact_info.tpu(Protocol::QUIC),
            );
            Ok(())
        })
    }

    fn set_public_tpu_forwards_address(
        &self,
        meta: Self::Metadata,
        public_tpu_forwards_addr: SocketAddr,
    ) -> Result<()> {
        debug!("set_public_tpu_forwards_address rpc request received: {public_tpu_forwards_addr}");

        meta.with_post_init(|post_init| {
            post_init
                .cluster_info
                .my_contact_info()
                .tpu_forwards(Protocol::QUIC)
                .ok_or_else(|| {
                    error!(
                        "The public TPU Forwards address isn't being published. The node is \
                         likely in repair mode. See help for --restricted-repair-only-mode for \
                         more information."
                    );
                    jsonrpc_core::error::Error::internal_error()
                })?;
            post_init
                .cluster_info
                .set_tpu_forwards_quic(public_tpu_forwards_addr)
                .map_err(|err| {
                    error!(
                        "Failed to set public TPU QUIC address to {public_tpu_forwards_addr}: \
                         {err}"
                    );
                    jsonrpc_core::error::Error::internal_error()
                })?;
            let my_contact_info = post_init.cluster_info.my_contact_info();
            warn!(
                "Public TPU Forwards address set to {:?} (quic)",
                my_contact_info.tpu_forwards(Protocol::QUIC),
            );
            Ok(())
        })
    }

    fn set_public_tvu_address(
        &self,
        meta: Self::Metadata,
        public_tvu_addr: SocketAddr,
    ) -> Result<()> {
        debug!("set_public_tvu_address rpc request received: {public_tvu_addr}");

        meta.with_post_init(|post_init| {
            post_init
                .cluster_info
                .my_contact_info()
                .tvu(Protocol::UDP)
                .ok_or_else(|| {
                    error!(
                        "The public TVU address isn't being published. The node is likely in \
                         repair mode. See help for --restricted-repair-only-mode for more \
                         information."
                    );
                    jsonrpc_core::error::Error::internal_error()
                })?;
            post_init
                .cluster_info
                .set_tvu_socket(public_tvu_addr)
                .map_err(|err| {
                    error!("Failed to set public TVU address to {public_tvu_addr}: {err}");
                    jsonrpc_core::error::Error::internal_error()
                })?;
            let my_contact_info = post_init.cluster_info.my_contact_info();
            warn!(
                "Public TVU addresses set to {:?}",
                my_contact_info.tvu(Protocol::UDP),
            );
            Ok(())
        })
    }

    fn manage_block_production(
        &self,
        meta: Self::Metadata,
        block_production_method: BlockProductionMethod,
        transaction_struct: TransactionStructure,
        num_workers: NonZeroUsize,
        scheduler_pacing: SchedulerPacing,
    ) -> Result<()> {
        debug!("manage_block_production rpc request received");

        if num_workers > BankingStage::max_num_workers() {
            return Err(jsonrpc_core::error::Error::invalid_params(format!(
                "Number of workers ({}) exceeds maximum allowed ({})",
                num_workers,
                BankingStage::max_num_workers()
            )));
        }

        if transaction_struct != TransactionStructure::View {
            warn!("TransactionStructure::Sdk has no effect on block production");
        }

        meta.with_post_init(|post_init| {
            if post_init
                .banking_control_sender
                .try_send(BankingControlMsg::Internal {
                    block_production_method,
                    num_workers,
                    config: SchedulerConfig { scheduler_pacing },
                })
                .is_err()
            {
                error!("Banking stage already switching schedulers");

                return Err(jsonrpc_core::error::Error::internal_error());
            }

            Ok(())
        })
    }

    fn is_generating_snapshots(&self, meta: Self::Metadata) -> Result<bool> {
        if let Some(snapshot_controller) = meta.snapshot_controller() {
            Ok(snapshot_controller.is_generating_snapshots())
        } else {
            Err(jsonrpc_core::error::Error::invalid_params(
                "snapshot_controller unavailable",
            ))
        }
    }

    fn blockstore_purge(&self, meta: Self::Metadata, maximum_purge_slot: Slot) -> Result<()> {
        meta.with_post_init(|post_init| {
            post_init
                .blockstore
                .send_manual_purge_request(maximum_purge_slot)
                .map_err(|err| jsonrpc_core::Error {
                    code: ErrorCode::InvalidRequest,
                    message: format!("{err}"),
                    data: None,
                })
        })
    }
}

impl AdminRpcImpl {
    fn set_shred_receiver_addresses(
        meta: AdminRpcRequestMetadata,
        addr: &str,
        kind: &str,
        target: fn(&AdminRpcRequestMetadataPostInit) -> &ArcSwap<ShredReceiverAddresses>,
    ) -> Result<()> {
        let addresses = parse_shred_receiver_addresses([addr]).map_err(|err| {
            Error::invalid_params(format!("invalid {kind} address for {addr}. Err: {err}"))
        })?;
        meta.with_post_init(|post_init| {
            target(post_init).store(Arc::new(addresses));
            Ok(())
        })
    }

    fn add_authorized_voter_keypair(
        meta: AdminRpcRequestMetadata,
        authorized_voter: Keypair,
    ) -> Result<()> {
        let mut authorized_voter_keypairs = meta.authorized_voter_keypairs.write().unwrap();

        if authorized_voter_keypairs
            .iter()
            .any(|x| x.pubkey() == authorized_voter.pubkey())
        {
            Err(jsonrpc_core::error::Error::invalid_params(
                "Authorized voter already present",
            ))
        } else {
            authorized_voter_keypairs.push(Arc::new(authorized_voter));
            Ok(())
        }
    }

    fn set_identity_keypair(
        meta: AdminRpcRequestMetadata,
        identity_keypair: Keypair,
        require_vote_history: bool,
    ) -> Result<()> {
        meta.with_post_init(|post_init| {
            let old_identity = post_init.cluster_info.id();
            let new_identity = identity_keypair.pubkey();
            if old_identity != new_identity {
                let root_bank = post_init.bank_forks.read().unwrap().root_bank();
                let epoch = root_bank.epoch();
                let staked_nodes = root_bank.epoch_staked_nodes(epoch).ok_or_else(|| {
                    error!("Missing epoch stakes for root bank epoch {epoch}");
                    jsonrpc_core::Error::internal_error()
                })?;
                let is_staked =
                    |identity| staked_nodes.get(identity).is_some_and(|stake| *stake > 0);
                if is_staked(&old_identity) && is_staked(&new_identity) {
                    return Err(jsonrpc_core::error::Error::invalid_params(format!(
                        "Changing identity from staked node {old_identity} to staked node \
                         {new_identity} is not supported"
                    )));
                }
            }

            if require_vote_history {
                let should_require_vote_history = {
                    let bank_forks = post_init.bank_forks.read().unwrap();
                    should_require_vote_history_file(
                        &bank_forks.working_bank(),
                        &post_init.vote_account,
                        &identity_keypair.pubkey(),
                    )
                };
                if should_require_vote_history {
                    let _ = VoteHistory::restore(
                        meta.vote_history_storage.as_ref(),
                        &identity_keypair.pubkey(),
                    )
                    .map_err(|err| {
                        jsonrpc_core::error::Error::invalid_params(format!(
                            "Unable to load vote history file for identity {}: {}. The vote \
                             account {} has prior Alpenglow votes. Ensure the vote history file \
                             is present or (dangerous) use --do-not-require-vote-history if you \
                             know what you're doing",
                            identity_keypair.pubkey(),
                            err,
                            post_init.vote_account
                        ))
                    })?;
                }
            }

            // Updaters block until the new key is in effect, so take a copy of the
            // list instead of running them under the lock.
            let notifiers = {
                let notifies = post_init.notifies.read().unwrap();
                notifies
                    .into_iter()
                    .map(|(key, notifier)| (key.clone(), Arc::clone(notifier)))
                    .collect::<Vec<_>>()
            };
            // Bail out rather than switch identity on top of a network layer that
            // may still be running under the old one. Updaters already run at this
            // point keep the new key, so the operator must retry to converge.
            for (key, notifier) in notifiers {
                notifier.update_key(&identity_keypair).map_err(|err| {
                    error!("Error updating network layer keypair: {err} on {key:?}");
                    jsonrpc_core::error::Error {
                        code: ErrorCode::InternalError,
                        message: format!("Failed to apply new identity to {key:?}: {err}"),
                        data: None,
                    }
                })?;
            }

            solana_metrics::set_host_id(new_identity.to_string());
            // Emit the datapoint after updating metrics to emit the new pubkey
            datapoint_info!(
                "validator-set_identity",
                ("old_id", old_identity.to_string(), String),
                ("new_id", new_identity.to_string(), String),
                ("version", solana_version::version!(), String),
            );
            post_init
                .cluster_info
                .set_keypair(Arc::new(identity_keypair));
            post_init
                .votor_event_sender
                .send(VotorEvent::SetIdentity)
                .map_err(|err| jsonrpc_core::error::Error {
                    code: ErrorCode::InternalError,
                    message: format!("Failed to send SetIdentity event: {err}").to_string(),
                    data: None,
                })?;

            warn!("Identity set to {new_identity}");
            Ok(())
        })
    }
}

// Start the Admin RPC interface
pub fn run(ledger_path: &Path, metadata: AdminRpcRequestMetadata) {
    let admin_rpc_path = admin_rpc_path(ledger_path);

    let event_loop = tokio::runtime::Builder::new_multi_thread()
        .thread_name("solAdminRpcEl")
        .worker_threads(3) // Three still seems like a lot, and better than the default of available core count
        .enable_all()
        .build()
        .unwrap();

    Builder::new()
        .name("solAdminRpc".to_string())
        .spawn(move || {
            let mut io = MetaIoHandler::default();
            io.extend_with(AdminRpcImpl.to_delegate());

            let validator_exit = metadata.validator_exit.clone();
            let server = ServerBuilder::with_meta_extractor(io, move |_req: &RequestContext| {
                metadata.clone()
            })
            .event_loop_executor(event_loop.handle().clone())
            .start(&format!("{}", admin_rpc_path.display()));

            match server {
                Err(err) => {
                    warn!("Unable to start admin rpc service: {err:?}");
                }
                Ok(server) => {
                    info!("started admin rpc service!");
                    let close_handle = server.close_handle();
                    validator_exit
                        .write()
                        .unwrap()
                        .register_exit(Box::new(move || {
                            close_handle.close();
                        }));

                    server.wait();
                }
            }
        })
        .unwrap();
}

fn admin_rpc_path(ledger_path: &Path) -> PathBuf {
    #[cfg(target_family = "windows")]
    {
        // More information about the wackiness of pipe names over at
        // https://docs.microsoft.com/en-us/windows/win32/ipc/pipe-names
        if let Some(ledger_filename) = ledger_path.file_name() {
            PathBuf::from(format!(
                "\\\\.\\pipe\\{}-admin.rpc",
                ledger_filename.to_string_lossy()
            ))
        } else {
            PathBuf::from("\\\\.\\pipe\\admin.rpc")
        }
    }
    #[cfg(not(target_family = "windows"))]
    {
        ledger_path.join("admin.rpc")
    }
}

// Connect to the Admin RPC interface
pub async fn connect(ledger_path: &Path) -> std::result::Result<gen_client::Client, RpcError> {
    connect_as(ledger_path).await
}

pub(crate) async fn connect_as<C: From<RpcChannel>>(
    ledger_path: &Path,
) -> std::result::Result<C, RpcError> {
    let admin_rpc_path = admin_rpc_path(ledger_path);
    if !admin_rpc_path.exists() {
        Err(RpcError::Client(format!(
            "{} does not exist",
            admin_rpc_path.display()
        )))
    } else {
        ipc::connect(admin_rpc_path).await
    }
}

// Create a runtime for use by client side admin RPC interface calls
pub fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .thread_name("solAdminRpcRt")
        .enable_all()
        // The agave-validator subcommands make few admin RPC calls and block
        // on the results so two workers is plenty
        .worker_threads(2)
        .build()
        .expect("new tokio runtime")
}

#[derive(Default, Deserialize, Clone)]
pub struct StakedNodesOverrides {
    #[serde(deserialize_with = "deserialize_pubkey_map")]
    pub staked_map_id: HashMap<Pubkey, u64>,
}

pub fn deserialize_pubkey_map<'de, D>(des: D) -> std::result::Result<HashMap<Pubkey, u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let container: HashMap<String, u64> = serde::Deserialize::deserialize(des)?;
    let mut container_typed: HashMap<Pubkey, u64> = HashMap::new();
    for (key, value) in container.iter() {
        let typed_key = Pubkey::try_from(key.as_str())
            .map_err(|_| serde::de::Error::invalid_type(serde::de::Unexpected::Map, &"PubKey"))?;
        container_typed.insert(typed_key, *value);
    }
    Ok(container_typed)
}

pub fn load_staked_nodes_overrides(
    path: &String,
) -> std::result::Result<StakedNodesOverrides, Box<dyn error::Error>> {
    debug!("Loading staked nodes overrides configuration from {path}");
    if Path::new(&path).exists() {
        let file = std::fs::File::open(path)?;
        Ok(serde_yaml::from_reader(file)?)
    } else {
        Err(format!("Staked nodes overrides provided '{path}' a non-existing file path.").into())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_snapshots::snapshot_config::SnapshotConfig,
        agave_votor::event::VotorEventSender,
        arc_swap::ArcSwap,
        assert_matches::assert_matches,
        crossbeam_channel::bounded,
        serde_json::Value,
        solana_accounts_db::{
            accounts_db::{ACCOUNTS_DB_CONFIG_FOR_TESTING, AccountsDbConfig},
            accounts_index::AccountSecondaryIndexes,
        },
        solana_core::{
            admin_rpc_post_init::{KeyUpdaterType, KeyUpdaters},
            consensus::tower_storage::NullTowerStorage,
            validator::{Validator, ValidatorConfig, ValidatorTpuConfig},
        },
        solana_gossip::{cluster_info::ClusterInfo, node::Node},
        solana_ledger::{
            blockstore::Blockstore,
            create_new_tmp_ledger,
            genesis_utils::{
                GenesisConfigInfo, create_genesis_config, create_genesis_config_with_leader,
            },
            get_tmp_ledger_path_auto_delete,
        },
        solana_net_utils::{SocketAddrSpace, sockets::bind_to_localhost_unique},
        solana_rpc::rpc::create_validator_exit,
        solana_runtime::{
            bank::{Bank, BankTestConfig},
            bank_forks::BankForks,
            genesis_utils::{ValidatorVoteKeypairs, create_genesis_config_with_vote_accounts},
        },
        solana_turbine::ShredReceiverAddresses,
        std::{collections::HashSet, fs::remove_dir_all, sync::atomic::AtomicBool},
        tokio::sync::mpsc,
    };

    #[derive(Default)]
    struct TestConfig {
        account_indexes: AccountSecondaryIndexes,
        votor_event_sender: Option<VotorEventSender>,
    }

    struct RpcHandler {
        io: MetaIoHandler<AdminRpcRequestMetadata>,
        meta: AdminRpcRequestMetadata,
    }

    impl RpcHandler {
        fn _start() -> Self {
            Self::start_with_config(TestConfig::default())
        }

        fn start_with_config(config: TestConfig) -> Self {
            let keypair = Arc::new(Keypair::new());
            let cluster_info = Arc::new(ClusterInfo::new(
                ContactInfo::new(
                    keypair.pubkey(),
                    solana_time_utils::timestamp(), // wallclock
                    0u16,                           // shred_version
                ),
                keypair,
                SocketAddrSpace::Unspecified,
            ));
            let exit = Arc::new(AtomicBool::new(false));
            let validator_exit = create_validator_exit(exit);
            let (bank_forks, vote_keypair) = new_bank_forks_with_config(BankTestConfig {
                accounts_db_config: AccountsDbConfig {
                    account_indexes: Some(config.account_indexes),
                    ..ACCOUNTS_DB_CONFIG_FOR_TESTING
                },
            });

            let (snapshot_request_sender, _) = bounded(1024);
            let snapshot_controller = Arc::new(SnapshotController::new(
                snapshot_request_sender.clone(),
                SnapshotConfig::default(),
                bank_forks.read().unwrap().root(),
            ));

            let ledger_path = get_tmp_ledger_path_auto_delete!();
            let blockstore = Arc::new(Blockstore::open(ledger_path.path()).unwrap());

            let vote_account = vote_keypair.pubkey();
            let start_progress = Arc::new(RwLock::new(ValidatorStartProgress::default()));
            let repair_whitelist = Arc::new(RwLock::new(HashSet::new()));
            let votor_event_sender = config.votor_event_sender.unwrap_or_else(|| {
                let (votor_event_sender, _) = bounded(1024);
                votor_event_sender
            });
            let block_engine_config = Arc::new(ArcSwap::from_pointee(BlockEngineConfig::default()));
            let relayer_config = Arc::new(ArcSwap::from_pointee(RelayerConfig::default()));
            let shred_receiver_addresses =
                Arc::new(ArcSwap::from_pointee(ShredReceiverAddresses::new()));
            let shred_retransmit_receiver_addresses = Arc::new(ArcSwap::default());
            let meta = AdminRpcRequestMetadata {
                rpc_addr: None,
                start_time: SystemTime::now(),
                start_progress,
                validator_exit,
                validator_exit_backpressure: HashMap::default(),
                authorized_voter_keypairs: Arc::new(RwLock::new(vec![vote_keypair])),
                tower_storage: Arc::new(NullTowerStorage {}),
                vote_history_storage: Arc::new(
                    agave_votor::vote_history_storage::NullVoteHistoryStorage::default(),
                ),
                post_init: Arc::new(RwLock::new(Some(AdminRpcRequestMetadataPostInit {
                    event_system: agave_event_system::EventSystem::stub(),
                    cluster_info,
                    bank_forks,
                    vote_account,
                    repair_whitelist,
                    notifies: Arc::new(RwLock::new(KeyUpdaters::default())),
                    repair_socket: Arc::new(bind_to_localhost_unique().expect("should bind")),
                    outstanding_repair_requests: Arc::<
                        RwLock<repair_service::OutstandingShredRepairs>,
                    >::default(),
                    node: None,
                    banking_control_sender: mpsc::channel(1).0,
                    snapshot_controller,
                    blockstore,
                    votor_event_sender,
                    block_engine_config,
                    relayer_config,
                    shred_receiver_addresses,
                    shred_retransmit_receiver_addresses,
                }))),
                staked_nodes_overrides: Arc::new(RwLock::new(HashMap::new())),
                rpc_to_plugin_manager_sender: None,
                enable_scheduler_bindings: false,
                bam_url: Arc::new(ArcSwap::from_pointee(None)),
                mev_configured: false,
                mev_inject_configured: false,
            };
            let mut io = MetaIoHandler::default();
            io.extend_with(AdminRpcImpl.to_delegate());

            Self { io, meta }
        }
    }

    fn new_bank_forks_with_config(
        config: BankTestConfig,
    ) -> (Arc<RwLock<BankForks>>, Arc<Keypair>) {
        let GenesisConfigInfo {
            genesis_config,
            voting_keypair,
            ..
        } = create_genesis_config(1_000_000_000);

        let bank = Bank::new_with_paths_for_tests(&genesis_config, Some(config), vec![], None);
        (BankForks::new_rw_arc(bank), Arc::new(voting_keypair))
    }

    // This test checks that the rpc call to `set_identity` works a expected with
    // Bank but without validator.
    #[test]
    fn test_set_identity() {
        let (votor_event_sender, votor_event_receiver) = bounded(1024);
        let rpc = RpcHandler::start_with_config(TestConfig {
            account_indexes: AccountSecondaryIndexes::default(),
            votor_event_sender: Some(votor_event_sender),
        });

        let RpcHandler { io, meta, .. } = rpc;

        let expected_validator_id = Keypair::new();
        let validator_id_bytes = format!("{:?}", expected_validator_id.to_bytes());

        let set_id_request = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"setIdentityFromBytes","params":[{validator_id_bytes}, false, false]}}"#,
        );
        let response = io.handle_request_sync(&set_id_request, meta.clone());
        let actual_parsed_response: Value =
            serde_json::from_str(&response.expect("actual response"))
                .expect("actual response deserialization");

        let expected_parsed_response: Value = serde_json::from_str(
            r#"{
                "id": 1,
                "jsonrpc": "2.0",
                "result": null
            }"#,
        )
        .expect("Failed to parse expected response");
        assert_eq!(actual_parsed_response, expected_parsed_response);

        let contact_info_request =
            r#"{"jsonrpc":"2.0","id":1,"method":"contactInfo","params":[]}"#.to_string();
        let response = io.handle_request_sync(&contact_info_request, meta.clone());
        let parsed_response: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");
        let actual_validator_id = parsed_response["result"]["id"]
            .as_str()
            .expect("Expected a string");
        assert_eq!(
            actual_validator_id,
            expected_validator_id.pubkey().to_string()
        );
        let event = votor_event_receiver
            .recv()
            .expect("Failed to receive SetIdentity event");
        assert_matches!(event, VotorEvent::SetIdentity);
    }

    #[test]
    fn test_set_identity_rejects_staked_to_staked_transition() {
        let rpc = RpcHandler::_start();
        let validators = [
            ValidatorVoteKeypairs::new_rand(),
            ValidatorVoteKeypairs::new_rand(),
        ];
        let old_identity = validators[0].node_keypair.pubkey();
        let GenesisConfigInfo { genesis_config, .. } =
            create_genesis_config_with_vote_accounts(1_000_000_000, &validators, vec![1, 1]);
        let bank = Bank::new_for_tests(&genesis_config);
        {
            let mut post_init = rpc.meta.post_init.write().unwrap();
            let post_init = post_init.as_mut().unwrap();
            post_init
                .cluster_info
                .set_keypair(Arc::new(validators[0].node_keypair.insecure_clone()));
            post_init.bank_forks = BankForks::new_rw_arc(bank);
        }

        assert_matches!(
            AdminRpcImpl::set_identity_keypair(
                rpc.meta.clone(),
                validators[1].node_keypair.insecure_clone(),
                false,
            ),
            Err(jsonrpc_core::Error {
                code: ErrorCode::InvalidParams,
                ..
            })
        );
        assert_eq!(
            rpc.meta
                .post_init
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .cluster_info
                .id(),
            old_identity
        );
    }

    #[test]
    fn test_vat_status() {
        let rpc = RpcHandler::_start();
        let RpcHandler { io, meta, .. } = rpc;
        let post_init = meta.post_init.read().unwrap().clone().unwrap();
        let bank = post_init.bank_forks.read().unwrap().root_bank();
        let current_epoch = bank.epoch();
        let epoch_vote_accounts = bank.epoch_vote_accounts(current_epoch).unwrap();
        let expected_in_vat = epoch_vote_accounts.contains_key(&post_init.vote_account);
        let expected_stake = epoch_vote_accounts
            .get(&post_init.vote_account)
            .map(|(stake, _vote_account)| *stake)
            .unwrap_or_default();

        let request =
            r#"{"jsonrpc":"2.0","id":1,"method":"validatorAdmissionTicketStatus","params":[]}"#;
        let response = io.handle_request_sync(request, meta.clone());
        let result: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");
        let status: AdminRpcValidatorAdmissionTicketStatus =
            serde_json::from_value(result["result"].clone()).unwrap();

        assert_eq!(status.vote_account, post_init.vote_account);
        assert!(status.voting_enabled);
        assert_eq!(status.current_epoch, current_epoch);
        assert_eq!(status.in_current_epoch_vat, expected_in_vat);
        assert_eq!(status.current_epoch_vote_account_stake, expected_stake);
        assert_eq!(
            status.current_epoch_vote_accounts,
            epoch_vote_accounts.len()
        );
    }

    struct TestValidatorWithAdminRpc {
        meta: AdminRpcRequestMetadata,
        io: MetaIoHandler<AdminRpcRequestMetadata>,
        validator_ledger_path: PathBuf,
        /// Kept alive for the lifetime of the test: `set_identity` reaches into
        /// live network services, which are gone once the validator is dropped.
        /// `Option` only so `Drop` can call the consuming `close()`.
        validator: Option<Validator>,
    }

    impl TestValidatorWithAdminRpc {
        fn new() -> Self {
            let leader_keypair = Keypair::new();
            let leader_node = Node::new_localhost_with_pubkey(&leader_keypair.pubkey());

            let validator_keypair = Keypair::new();
            let validator_node = Node::new_localhost_with_pubkey(&validator_keypair.pubkey());
            let genesis_config =
                create_genesis_config_with_leader(10_000, &leader_keypair.pubkey(), 1000)
                    .genesis_config;
            let (validator_ledger_path, _blockhash) = create_new_tmp_ledger!(&genesis_config);

            let voting_keypair = Arc::new(Keypair::new());
            let voting_pubkey = voting_keypair.pubkey();
            let authorized_voter_keypairs = Arc::new(RwLock::new(vec![voting_keypair]));
            let validator_config = ValidatorConfig {
                rpc_addrs: Some((
                    validator_node.info.rpc().unwrap(),
                    validator_node.info.rpc_pubsub().unwrap(),
                )),
                ..ValidatorConfig::default_for_test()
            };
            let start_progress = Arc::new(RwLock::new(ValidatorStartProgress::default()));

            let post_init = Arc::new(RwLock::new(None));
            let meta = AdminRpcRequestMetadata {
                rpc_addr: validator_config.rpc_addrs.map(|(rpc_addr, _)| rpc_addr),
                start_time: SystemTime::now(),
                start_progress: start_progress.clone(),
                validator_exit: validator_config.validator_exit.clone(),
                validator_exit_backpressure: HashMap::default(),
                authorized_voter_keypairs: authorized_voter_keypairs.clone(),
                tower_storage: Arc::new(NullTowerStorage {}),
                vote_history_storage: Arc::new(
                    agave_votor::vote_history_storage::NullVoteHistoryStorage::default(),
                ),
                post_init: post_init.clone(),
                staked_nodes_overrides: Arc::new(RwLock::new(HashMap::new())),
                rpc_to_plugin_manager_sender: None,
                enable_scheduler_bindings: false,
                bam_url: Arc::new(ArcSwap::from_pointee(None)),
                mev_configured: false,
                mev_inject_configured: false,
            };

            let validator = Validator::new(
                validator_node,
                Arc::new(validator_keypair),
                &validator_ledger_path,
                &voting_pubkey,
                authorized_voter_keypairs,
                vec![leader_node.info],
                &validator_config,
                None, // rpc_to_plugin_manager_receiver
                start_progress.clone(),
                SocketAddrSpace::Unspecified,
                ValidatorTpuConfig::new_for_tests(),
                post_init.clone(),
                None,
            )
            .expect("assume successful validator start");
            assert_eq!(
                *start_progress.read().unwrap(),
                ValidatorStartProgress::Running
            );
            let post_init = post_init.read().unwrap();

            assert!(post_init.is_some());
            let post_init = post_init.as_ref().unwrap();
            let notifies = post_init.notifies.read().unwrap();
            let updater_keys: HashSet<KeyUpdaterType> =
                notifies.into_iter().map(|(key, _)| key.clone()).collect();
            assert_eq!(
                updater_keys,
                HashSet::from_iter(vec![
                    KeyUpdaterType::Tpu,
                    KeyUpdaterType::TpuForwards,
                    KeyUpdaterType::TpuVote,
                    KeyUpdaterType::Forward,
                    KeyUpdaterType::RpcService,
                    KeyUpdaterType::Votor,
                    KeyUpdaterType::VotorPeerListService,
                    KeyUpdaterType::BamConnection,
                ])
            );
            let mut io = MetaIoHandler::default();
            io.extend_with(AdminRpcImpl.to_delegate());
            Self {
                meta,
                io,
                validator_ledger_path,
                validator: Some(validator),
            }
        }

        fn handle_request(&self, request: &str) -> Option<String> {
            self.io.handle_request_sync(request, self.meta.clone())
        }
    }

    impl Drop for TestValidatorWithAdminRpc {
        fn drop(&mut self) {
            self.validator
                .take()
                .expect("validator is only taken here")
                .close();
            remove_dir_all(self.validator_ledger_path.clone()).unwrap();
        }
    }

    #[test]
    fn test_no_post_init_no_snapshot_controller() {
        let validator_exit = create_validator_exit(Arc::new(AtomicBool::new(false)));
        let voting_keypair = Arc::new(Keypair::new());
        let authorized_voter_keypairs = Arc::new(RwLock::new(vec![voting_keypair]));
        let start_progress = Arc::new(RwLock::new(ValidatorStartProgress::default()));

        let post_init = Arc::new(RwLock::new(None));
        let meta = AdminRpcRequestMetadata {
            rpc_addr: None,
            start_time: SystemTime::now(),
            start_progress: start_progress.clone(),
            validator_exit,
            validator_exit_backpressure: HashMap::default(),
            authorized_voter_keypairs: authorized_voter_keypairs.clone(),
            tower_storage: Arc::new(NullTowerStorage {}),
            vote_history_storage: Arc::new(
                agave_votor::vote_history_storage::NullVoteHistoryStorage::default(),
            ),
            post_init: post_init.clone(),
            staked_nodes_overrides: Arc::new(RwLock::new(HashMap::new())),
            rpc_to_plugin_manager_sender: None,
            enable_scheduler_bindings: false,
            bam_url: Arc::new(ArcSwap::from_pointee(None)),
            mev_configured: false,
            mev_inject_configured: false,
        };

        let snapshot_controller = meta.snapshot_controller();
        assert!(snapshot_controller.is_none());
    }

    // This test checks that `set_identity` call works with working validator and client.
    #[test]
    fn test_set_identity_with_validator() {
        let test_validator = TestValidatorWithAdminRpc::new();
        let expected_validator_id = Keypair::new();
        let validator_id_bytes = format!("{:?}", expected_validator_id.to_bytes());

        let set_id_request = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"setIdentityFromBytes","params":[{validator_id_bytes}, false, false]}}"#,
        );
        let response = test_validator.handle_request(&set_id_request);
        let actual_parsed_response: Value =
            serde_json::from_str(&response.expect("actual response"))
                .expect("actual response deserialization");

        let expected_parsed_response: Value = serde_json::from_str(
            r#"{
                "id": 1,
                "jsonrpc": "2.0",
                "result": null
            }"#,
        )
        .expect("Failed to parse expected response");
        assert_eq!(actual_parsed_response, expected_parsed_response);

        let contact_info_request =
            r#"{"jsonrpc":"2.0","id":1,"method":"contactInfo","params":[]}"#.to_string();
        let response = test_validator.handle_request(&contact_info_request);
        let parsed_response: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");
        let actual_validator_id = parsed_response["result"]["id"]
            .as_str()
            .expect("Expected a string");
        assert_eq!(
            actual_validator_id,
            expected_validator_id.pubkey().to_string()
        );

        let contact_info_request =
            r#"{"jsonrpc":"2.0","id":1,"method":"exit","params":[]}"#.to_string();
        let exit_response = test_validator.handle_request(&contact_info_request);
        let actual_parsed_response: Value =
            serde_json::from_str(&exit_response.expect("actual response"))
                .expect("actual response deserialization");
        assert_eq!(actual_parsed_response, expected_parsed_response);
    }

    #[test]
    fn test_is_generating_snapshots() {
        // Test with snapshots enabled
        let rpc = RpcHandler::start_with_config(TestConfig::default());
        let RpcHandler { io, meta, .. } = rpc;

        let request = r#"{"jsonrpc":"2.0","id":1,"method":"isGeneratingSnapshots","params":[]}"#;
        let response = io.handle_request_sync(request, meta.clone());
        let result: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");

        // Should return a boolean result indicating if snapshots are being generated
        assert!(result["result"].is_boolean());
        // Verify that snapshots are being generated since the test setup includes a snapshot controller
        assert!(result["result"].as_bool().unwrap());
    }

    #[test]
    fn test_is_generating_snapshots_no_controller() {
        // Test with snapshots enabled
        let rpc = RpcHandler::start_with_config(TestConfig::default());
        let RpcHandler { io, .. } = rpc;

        // Test with no post_init (snapshot_controller unavailable)
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"isGeneratingSnapshots","params":[]}"#;
        let validator_exit = create_validator_exit(Arc::new(AtomicBool::new(false)));
        let authorized_voter_keypairs = Arc::new(RwLock::new(vec![Arc::new(Keypair::new())]));
        let start_progress = Arc::new(RwLock::new(ValidatorStartProgress::default()));

        let meta_no_post_init = AdminRpcRequestMetadata {
            rpc_addr: None,
            start_time: SystemTime::now(),
            start_progress,
            validator_exit,
            validator_exit_backpressure: HashMap::default(),
            authorized_voter_keypairs,
            tower_storage: Arc::new(NullTowerStorage {}),
            vote_history_storage: Arc::new(
                agave_votor::vote_history_storage::NullVoteHistoryStorage::default(),
            ),
            post_init: Arc::new(RwLock::new(None)),
            staked_nodes_overrides: Arc::new(RwLock::new(HashMap::new())),
            rpc_to_plugin_manager_sender: None,
            enable_scheduler_bindings: false,
            bam_url: Arc::new(ArcSwap::from_pointee(None)),
            mev_configured: false,
            mev_inject_configured: false,
        };

        let response = io.handle_request_sync(request, meta_no_post_init);
        let result: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");

        // Should return an error when snapshot_controller is unavailable
        assert!(result["error"].is_object());
        assert_eq!(
            result["error"]["message"].as_str().unwrap(),
            "snapshot_controller unavailable"
        );
    }

    fn assert_rpc_response(response: Option<String>, expected_json: &str) {
        let expected: Value = serde_json::from_str(expected_json).expect("expected response");
        let actual: Value = serde_json::from_str(&response.expect("actual response"))
            .expect("actual response deserialization");
        assert_eq!(actual, expected);
    }

    // Without `--mev-socket` both MEV methods answer with a sane, typed result.
    #[test]
    fn test_mev_status_and_detach_without_a_host() {
        let test_validator = TestValidatorWithAdminRpc::new();
        let response = test_validator
            .handle_request(r#"{"jsonrpc":"2.0","id":1,"method":"mevStatus"}"#)
            .unwrap();
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        let status: solana_core::mev::MevAdminStatus =
            serde_json::from_value(response["result"].clone()).unwrap();
        assert_eq!(status, solana_core::mev::MevAdminStatus::default());
        // There as zeros, which the typed read would also take for missing.
        for name in [
            "detachBudget",
            "detachBudgetTapShare",
            "detachBudgetWakeLimits",
            "detachBudgetSubscriptionKeys",
            "lastTapShareDetachPpm",
        ] {
            assert_eq!(response["result"][name], serde_json::json!(0), "{name}");
        }

        let response = test_validator
            .handle_request(r#"{"jsonrpc":"2.0","id":2,"method":"mevDetach"}"#)
            .unwrap();
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(
            response["result"],
            serde_json::json!({"configured": false, "requested": false, "generation": 0})
        );
    }

    #[test]
    fn test_set_bam_config_wire_params() {
        use {crate::commands::bam, serde_json::json};

        let ledger = tempfile::tempdir().unwrap();
        let (tx, rx) = crossbeam_channel::unbounded();
        let mut io = jsonrpc_core::IoHandler::default();
        io.add_sync_method("setBamUrl", move |params| {
            tx.send(json!(params)).unwrap();
            Ok(Value::Null)
        });
        let server = ServerBuilder::new(io)
            .start(admin_rpc_path(ledger.path()).to_str().unwrap())
            .unwrap();

        for (args, expected) in [
            (&["node"][..], json!(["http://node:50055"])),
            (&[""], json!([null])),
            (
                &["node", "--bam-direct"],
                json!(["http://node:50055", true]),
            ),
        ] {
            let matches =
                bam::command().get_matches_from([&["set-bam-config", "--bam-url"], args].concat());
            bam::execute(&matches, ledger.path()).unwrap();
            assert_eq!(rx.try_recv().unwrap(), expected);
        }
        server.close();
    }

    // This test checks that `setBamUrl` call works as expected when setting and clearing the BAM URL.
    #[test]
    fn test_set_bam_url() {
        let mut test_validator = TestValidatorWithAdminRpc::new();
        let bam_url = |test_validator: &TestValidatorWithAdminRpc| {
            test_validator.meta.bam_url.load().as_ref().clone()
        };
        let registry_node = Some(BamUrl {
            url: "http://example.com:8080/bam".to_string(),
            direct: false,
        });

        let set_initial_bam_url_request = r#"{"jsonrpc":"2.0","id":1,"method":"setBamUrl","params":["http://example.com:8080/bam"]}"#;
        let response = test_validator.handle_request(set_initial_bam_url_request);

        assert_rpc_response(response, r#"{"id":1,"jsonrpc":"2.0","result":null}"#);
        assert_eq!(bam_url(&test_validator), registry_node);

        let set_direct_bam_url_request =
            r#"{"jsonrpc":"2.0","id":1,"method":"setBamUrl","params":["http://203.0.113.1",true]}"#;
        let response = test_validator.handle_request(set_direct_bam_url_request);

        assert_rpc_response(response, r#"{"id":1,"jsonrpc":"2.0","result":null}"#);
        let pinned_node = Some(BamUrl {
            url: "http://203.0.113.1:50055".to_string(),
            direct: true,
        });
        assert_eq!(bam_url(&test_validator), pinned_node);

        let response = test_validator.handle_request(
            r#"{"jsonrpc":"2.0","id":1,"method":"setBamUrl","params":[null,true]}"#,
        );
        let response: Value = serde_json::from_str(&response.unwrap()).unwrap();
        assert_eq!(response["error"]["code"], -32602);
        assert_eq!(bam_url(&test_validator), pinned_node);

        let response = test_validator.handle_request(set_initial_bam_url_request);
        assert_rpc_response(response, r#"{"id":1,"jsonrpc":"2.0","result":null}"#);
        assert_eq!(bam_url(&test_validator), registry_node);

        let set_bad_string_bam_url_request =
            r#"{"jsonrpc":"2.0","id":1,"method":"setBamUrl","params":["not a url"]}"#;
        let response = test_validator.handle_request(set_bad_string_bam_url_request);

        assert_rpc_response(
            response,
            r#"{
                "id": 1,
                "jsonrpc": "2.0",
                "error": {
                    "code": -32602,
                    "message": "BAM Invalid URL format: not a url: invalid international domain name"
                }
            }"#,
        );
        assert_eq!(bam_url(&test_validator), registry_node);

        let disable_bam_url_request =
            r#"{"jsonrpc":"2.0","id":1,"method":"setBamUrl","params":[null]}"#;

        let response = test_validator.handle_request(disable_bam_url_request);

        assert_rpc_response(response, r#"{"id":1,"jsonrpc":"2.0","result":null}"#);
        assert_eq!(bam_url(&test_validator), None);

        test_validator.meta.enable_scheduler_bindings = true;
        let response = test_validator.handle_request(set_initial_bam_url_request);
        assert!(response.unwrap().contains("\"error\""));
        assert_eq!(bam_url(&test_validator), None);
    }

    // Design 30: with no host installed, `mevStatus` (no params) reports `bamExcluded` from this
    // validator's MEV configuration, in step with `setBamUrl`, while `configured` and `attached`
    // keep their meaning (a host is installed); without MEV it is the default status again.
    #[test]
    fn test_mev_status_bam_excluded_follows_the_mev_configuration() {
        let mut test_validator = TestValidatorWithAdminRpc::new();
        let status = |test_validator: &TestValidatorWithAdminRpc| {
            let response = test_validator
                .handle_request(r#"{"jsonrpc":"2.0","id":1,"method":"mevStatus"}"#)
                .unwrap();
            let response: serde_json::Value = serde_json::from_str(&response).unwrap();
            // Present on the wire under that name, for both values.
            let expected = serde_json::Value::Bool(test_validator.meta.mev_configured);
            assert_eq!(response["result"]["bamExcluded"], expected);
            serde_json::from_value::<solana_core::mev::MevAdminStatus>(response["result"].clone())
                .unwrap()
        };
        let set = |test_validator: &TestValidatorWithAdminRpc, url: serde_json::Value| {
            let request = serde_json::json!(
                {"jsonrpc": "2.0", "id": 1, "method": "setBamUrl", "params": [url]}
            );
            let response = test_validator.handle_request(&request.to_string()).unwrap();
            serde_json::from_str::<serde_json::Value>(&response).unwrap()
        };

        test_validator.meta.mev_configured = true;
        let configured = status(&test_validator);
        assert_eq!(
            configured,
            solana_core::mev::MevAdminStatus {
                bam_excluded: true,
                ..solana_core::mev::MevAdminStatus::default()
            }
        );
        assert!(!configured.configured && !configured.attached);
        let refused = set(&test_validator, "http://bam.example:50055".into());
        assert_eq!(refused["error"]["message"], SET_BAM_URL_WITH_MEV);
        assert_eq!(test_validator.meta.bam_url.load().as_ref(), &None);
        let cleared = set(&test_validator, serde_json::Value::Null);
        assert_eq!(cleared["result"], serde_json::Value::Null);
        assert!(cleared.get("error").is_none());

        test_validator.meta.mev_configured = false;
        assert_eq!(
            status(&test_validator),
            solana_core::mev::MevAdminStatus::default()
        );
        let accepted = set(&test_validator, "http://bam.example:50055".into());
        assert!(accepted.get("error").is_none(), "{accepted}");
        assert_eq!(
            test_validator.meta.bam_url.load().as_ref(),
            &Some(BamUrl {
                url: "http://bam.example:50055".to_string(),
                direct: false,
            })
        );
    }

    // Design 30: while this validator has the MEV feature, `setBamUrl` with a URL (a node's or a
    // registry's, valid or not, with or without `direct`) is refused with one clear error and
    // changes nothing; a clear (null, empty or blank) is accepted. Without MEV the same URLs are
    // accepted.
    #[test]
    fn test_set_bam_url_with_mev() {
        let mut test_validator = TestValidatorWithAdminRpc::new();
        test_validator.meta.mev_configured = true;
        let request = |url: serde_json::Value| {
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "setBamUrl", "params": [url]})
                .to_string()
        };
        let direct_request = |url: serde_json::Value| {
            serde_json::json!(
                {"jsonrpc": "2.0", "id": 1, "method": "setBamUrl", "params": [url, true]}
            )
            .to_string()
        };
        let refused = serde_json::json!({
            "id": 1,
            "jsonrpc": "2.0",
            "error": {"code": -32602, "message": SET_BAM_URL_WITH_MEV},
        })
        .to_string();
        let accepted = r#"{"id":1,"jsonrpc":"2.0","result":null}"#;
        let urls = [
            "http://bam.example:50055",
            "bam.example",
            "https://registry.example/v1/nodes",
            "not a url",
        ];
        for url in urls {
            let response = test_validator.handle_request(&request(url.into()));
            assert_rpc_response(response, &refused);
            assert_eq!(test_validator.meta.bam_url.load().as_ref(), &None, "{url}");
            let response = test_validator.handle_request(&direct_request(url.into()));
            assert_rpc_response(response, &refused);
            assert_eq!(
                test_validator.meta.bam_url.load().as_ref(),
                &None,
                "{url} direct"
            );
        }
        for message in [
            "--mev-socket",
            "choose one",
            "clearing the BAM URL is allowed",
        ] {
            assert!(SET_BAM_URL_WITH_MEV.contains(message), "{message}");
        }

        for clear in [serde_json::Value::Null, "".into(), "   ".into()] {
            test_validator.meta.bam_url.store(Arc::new(Some(BamUrl {
                url: "http://left.example:50055".to_string(),
                direct: false,
            })));
            let response = test_validator.handle_request(&request(clear.clone()));
            assert_rpc_response(response, accepted);
            assert_eq!(
                test_validator.meta.bam_url.load().as_ref(),
                &None,
                "{clear}"
            );
        }

        // A control: the same validator without MEV.
        test_validator.meta.mev_configured = false;
        for (url, stored) in [
            ("http://bam.example:50055", "http://bam.example:50055"),
            (
                "https://registry.example/v1/nodes",
                "https://registry.example/v1/nodes",
            ),
        ] {
            let response = test_validator.handle_request(&request(url.into()));
            assert_rpc_response(response, accepted);
            assert_eq!(
                test_validator.meta.bam_url.load().as_ref(),
                &Some(BamUrl {
                    url: stored.to_string(),
                    direct: false,
                })
            );
        }
    }

    // Design 30: with the MEV feature and external scheduler bindings both configured, `setBamUrl`
    // with a URL (valid or not) is refused with one error naming both, and changes nothing; a clear
    // is accepted. With the bindings alone the error names only them.
    #[test]
    fn test_set_bam_url_with_mev_and_scheduler_bindings() {
        let stored_bam = Some(BamUrl {
            url: "http://left.example:50055".to_string(),
            direct: false,
        });
        let mut test_validator = TestValidatorWithAdminRpc::new();
        test_validator.meta.enable_scheduler_bindings = true;
        let request = |url: serde_json::Value| {
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "setBamUrl", "params": [url]})
                .to_string()
        };
        for option in ["--mev-socket", "--enable-scheduler-bindings"] {
            assert!(
                SET_BAM_URL_WITH_MEV_AND_BINDINGS.contains(option),
                "{option}"
            );
        }

        for (mev_configured, message) in [
            (true, SET_BAM_URL_WITH_MEV_AND_BINDINGS),
            (false, "BAM conflicts with external scheduler bindings"),
        ] {
            test_validator.meta.mev_configured = mev_configured;
            let refused = serde_json::json!({
                "id": 1,
                "jsonrpc": "2.0",
                "error": {"code": -32602, "message": message},
            })
            .to_string();
            test_validator
                .meta
                .bam_url
                .store(Arc::new(stored_bam.clone()));
            for url in [
                "http://bam.example:50055",
                "https://registry.example/v1/nodes",
                "not a url",
            ] {
                let response = test_validator.handle_request(&request(url.into()));
                assert_rpc_response(response, &refused);
                assert_eq!(
                    test_validator.meta.bam_url.load().as_ref(),
                    &stored_bam,
                    "{url}"
                );
            }
        }

        test_validator.meta.mev_configured = true;
        for clear in [serde_json::Value::Null, "".into(), "   ".into()] {
            test_validator
                .meta
                .bam_url
                .store(Arc::new(stored_bam.clone()));
            let response = test_validator.handle_request(&request(clear.clone()));
            assert_rpc_response(response, r#"{"id":1,"jsonrpc":"2.0","result":null}"#);
            assert_eq!(
                test_validator.meta.bam_url.load().as_ref(),
                &None,
                "{clear}"
            );
        }
    }

    #[test]
    fn test_set_and_get_mev_gate_admin_rpc() {
        struct GateReset;
        impl Drop for GateReset {
            fn drop(&mut self) {
                solana_core::mev::MevGate::reset_global();
            }
        }
        let _reset = GateReset;
        solana_core::mev::MevGate::reset_global();

        let rpc = RpcHandler::_start();
        let RpcHandler { io, mut meta } = rpc;

        let call = |meta: &AdminRpcRequestMetadata, req: &serde_json::Value| -> Value {
            let raw = io
                .handle_request_sync(&req.to_string(), meta.clone())
                .expect("rpc response");
            serde_json::from_str(&raw).expect("valid json")
        };

        // 1. Default getMevGate reports everything OFF.
        let res = call(
            &meta,
            &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMevGate","params":[]}),
        );
        let status: solana_core::mev::MevGateStatus =
            serde_json::from_value(res["result"].clone()).unwrap();
        assert_eq!(status.wait_us, 0);
        assert!(!status.batch_split);
        assert!(!status.inject_configured);

        // 2. Enabling without --mev-inject at startup is refused (both wait_us > 0 and batch_split).
        for params in [
            serde_json::json!({"waitUs": 1500}),
            serde_json::json!({"batchSplit": true}),
        ] {
            let res = call(
                &meta,
                &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"setMevGate","params":[params]}),
            );
            assert_eq!(
                res["error"]["message"].as_str(),
                Some(SET_MEV_GATE_WITHOUT_INJECT)
            );
        }

        // 3. Enabling while BAM URL is set is refused even if mev_inject_configured were true.
        meta.mev_configured = true;
        meta.mev_inject_configured = true;
        meta.bam_url.store(Arc::new(Some(BamUrl {
            url: "http://bam.example:50055".to_string(),
            direct: false,
        })));
        let res = call(
            &meta,
            &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"setMevGate","params":[{"waitUs": 1000}]}),
        );
        assert_eq!(
            res["error"]["message"].as_str(),
            Some(SET_MEV_GATE_WITH_BAM)
        );
        meta.bam_url.store(Arc::new(None));

        // 4. With --mev-inject and no BAM, setMevGate applies updates + hard clamps atomically.
        let res = call(
            &meta,
            &serde_json::json!({
                "jsonrpc":"2.0","id":1,"method":"setMevGate",
                "params":[{
                    "waitUs": 99999,
                    "decisionWaitUs": 50000,
                    "batchSplit": true,
                    "slotBudgetUs": 200000,
                    "minSlotRemainingMs": 5,
                    "dryRun": true
                }]
            }),
        );
        let status: solana_core::mev::MevGateStatus =
            serde_json::from_value(res["result"].clone()).unwrap();
        assert_eq!(status.wait_us, solana_core::mev::MAX_MEV_GATE_WAIT_US);
        assert_eq!(
            status.decision_wait_us,
            solana_core::mev::MAX_MEV_GATE_WAIT_US
        );
        assert!(status.batch_split);
        assert_eq!(
            status.slot_budget_us,
            solana_core::mev::MAX_MEV_GATE_SLOT_BUDGET_US
        );
        assert_eq!(
            status.min_slot_remaining_ms,
            solana_core::mev::MIN_MEV_GATE_MIN_SLOT_REMAINING_MS
        );
        assert!(status.dry_run);
        assert!(status.inject_configured);
        assert!(!status.bam_active);

        // 5. Partial update toggles dry_run off and adjusts decisionWaitUs.
        let res = call(
            &meta,
            &serde_json::json!({
                "jsonrpc":"2.0","id":1,"method":"setMevGate",
                "params":[{"waitUs": 3000, "decisionWaitUs": 800, "dryRun": false}]
            }),
        );
        let status: solana_core::mev::MevGateStatus =
            serde_json::from_value(res["result"].clone()).unwrap();
        assert_eq!(status.wait_us, 3000);
        assert_eq!(status.decision_wait_us, 800);
        assert_eq!(status.effective_decision_wait_us, 800);
        assert!(status.batch_split);
        assert!(!status.dry_run);

        // 6. Setting waitUs = 0, batchSplit = false disarms cleanly.
        let res = call(
            &meta,
            &serde_json::json!({
                "jsonrpc":"2.0","id":1,"method":"setMevGate",
                "params":[{"waitUs": 0, "batchSplit": false}]
            }),
        );
        let status: solana_core::mev::MevGateStatus =
            serde_json::from_value(res["result"].clone()).unwrap();
        assert_eq!(status.wait_us, 0);
        assert!(!status.batch_split);
    }
}
