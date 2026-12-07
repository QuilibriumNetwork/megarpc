//! The node, assembled as subtensor's node assembles a full node (node/src/service.rs's
//! `new_partial` and `new_full`), for one that imports, finalizes and serves the network but
//! authors nothing: the client over ParityDB, GRANDPA's block import (with upstream's patch
//! skipping two finney justifications and one testnet one), the import queue of the consensus
//! mode, the network (warp sync with upstream's set id patches and trusted checkpoint), and the
//! GRANDPA voter as a non-authority runs it. Not ported: telemetry, Prometheus, the RPC servers
//! (sc-service's `spawn_tasks` always starts one), offchain workers, authoring, and Frontier's
//! mapping database and RPC (megarpc reads EVM receipts from the runtime's storage).

use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use node_subtensor_runtime::{RuntimeApi, opaque::Block};
use sc_chain_spec::ChainType;
use sc_client_api::BlockBackend;
use sc_consensus_babe::BabeWorkerHandle;
use sc_network_sync::SyncingService;
use sc_network_sync::strategy::warp::{WarpSyncConfig, WarpSyncProvider};
use sc_service::{Configuration, TaskManager, error::Error as ServiceError};
use sc_transaction_pool_api::OffchainTransactionPoolFactory;
use sp_core::H256;
use sp_runtime::traits::{Block as BlockT, NumberFor};

use super::client::{FullBackend, FullClient, FullSelectChain, HostFunctions, RuntimeExecutor};
use super::consensus::{self, Mechanism};
use super::tap::Tap;
use super::warp;

/// Justifications are imported and generated at least this often (upstream's).
const GRANDPA_JUSTIFICATION_PERIOD: u32 = 512;

/// A running node: its task manager (whose future ends when an essential task does) and what
/// the rest of megarpc reads it through.
pub(crate) struct Running {
    pub(crate) task_manager: TaskManager,
    pub(crate) client: Arc<FullClient>,
    pub(crate) sync: Arc<SyncingService<Block>>,
    _babe_worker: Option<BabeWorkerHandle<Block>>,
}

/// The finney and testnet blocks whose GRANDPA justifications upstream skips on import.
#[allow(clippy::expect_used)]
fn skip_block_justifications(chain_type: ChainType) -> HashSet<H256> {
    let hashes: &[&str] = if chain_type == ChainType::Live {
        &[
            "0xb49f8cd2a49b51a493fc55a8c9524ba08c3aa6b702f20af02878c1ec68e3ff5f", // 5,614,869
            "0x04c71efb77060bfacfb49cd61826d594148ccda2ee23d66c7db819b16b55911c", // 5,614,888
        ]
    } else {
        &["0x819a5e54ffa2d267d469c6da44de5e8819b1aad1717a1389c959eab4349722ca"] // 4,589,660
    };
    hashes.iter().map(|h| H256::from_str(h).expect("a block hash")).collect()
}

fn warp_sync_provider(
    genesis_hash: H256,
    chain_type: ChainType,
    backend: Arc<FullBackend>,
    authority_set: sc_consensus_grandpa::SharedAuthoritySet<H256, NumberFor<Block>>,
    trusted_checkpoint: Option<sc_consensus_grandpa::AuthoritySetHardFork<Block>>,
) -> WarpSyncConfig<Block> {
    let config = warp::config(genesis_hash, chain_type);
    tracing::debug!("{}", config.log_message());
    let initial_set_id = config.one_time_initial_set_id(trusted_checkpoint.is_some());
    let inner = sc_consensus_grandpa::warp_proof::NetworkProvider::new(
        backend,
        authority_set,
        config.into_hard_forks(trusted_checkpoint),
    );
    let provider: Arc<dyn WarpSyncProvider<Block>> = match initial_set_id {
        Some(initial_set_id) => Arc::new(warp::InitialSetIdProvider::new(inner, initial_set_id)),
        None => Arc::new(inner),
    };
    WarpSyncConfig::WithProvider(provider)
}

/// Starts the node in `mechanism`'s mode. In Aura mode, `babe_switch` is set (and the node's
/// task manager ends) once the chain is on BABE.
pub(crate) async fn start(
    config: Configuration,
    mechanism: Mechanism,
    skip_history_backfill: bool,
    babe_switch: Arc<AtomicBool>,
    tap: Arc<Tap>,
) -> Result<Running, ServiceError> {
    match config.network.network_backend {
        sc_network::config::NetworkBackendType::Libp2p => {
            start_with::<sc_network::NetworkWorker<_, _>>(config, mechanism, skip_history_backfill, babe_switch, tap)
                .await
        }
        sc_network::config::NetworkBackendType::Litep2p => {
            start_with::<sc_network::Litep2pNetworkBackend>(config, mechanism, skip_history_backfill, babe_switch, tap)
                .await
        }
    }
}

#[allow(clippy::expect_used)]
async fn start_with<NB>(
    config: Configuration,
    mechanism: Mechanism,
    skip_history_backfill: bool,
    babe_switch: Arc<AtomicBool>,
    tap: Arc<Tap>,
) -> Result<Running, ServiceError>
where
    NB: sc_network::NetworkBackend<Block, <Block as BlockT>::Hash>,
{
    let executor = sc_service::new_wasm_executor::<HostFunctions>(&config.executor);
    let (client, backend, keystore_container, task_manager) =
        sc_service::new_full_parts::<Block, RuntimeApi, RuntimeExecutor>(&config, None, executor)?;
    let client = Arc::new(client);
    let select_chain: FullSelectChain = sc_consensus::LongestChain::new(backend.clone());

    let (grandpa_block_import, grandpa_link) = sc_consensus_grandpa::block_import(
        client.clone(),
        GRANDPA_JUSTIFICATION_PERIOD,
        &client,
        select_chain.clone(),
        None,
        Some(skip_block_justifications(config.chain_spec.chain_type())),
    )?;

    let transaction_pool = Arc::from(
        sc_transaction_pool::Builder::new(task_manager.spawn_essential_handle(), client.clone(), false.into())
            .with_options(config.transaction_pool.clone())
            .build(),
    );

    let import = match consensus::build(
        mechanism,
        client.clone(),
        backend.clone(),
        &config,
        &task_manager,
        grandpa_block_import,
        transaction_pool.clone(),
        skip_history_backfill,
        tap,
    ) {
        Ok(import) => import,
        Err(e) => {
            // (A BABE start on a runtime still on Aura.) The tasks stop before the pool they
            // serve goes, or the pool's background task ends and reports itself failed.
            drop(task_manager);
            return Err(e);
        }
    };

    let mut net_config = sc_network::config::FullNetworkConfiguration::<_, _, NB>::new(&config.network, None);
    let peer_store_handle = net_config.peer_store_handle();
    let metrics = NB::register_notification_metrics(None);
    let genesis_hash = client.block_hash(0u32)?.expect("the genesis block is stored");
    let grandpa_protocol_name = sc_consensus_grandpa::protocol_standard_name(&genesis_hash, &config.chain_spec);
    let (grandpa_protocol_config, grandpa_notification_service) = sc_consensus_grandpa::grandpa_peers_set_config::<_, NB>(
        grandpa_protocol_name.clone(),
        metrics.clone(),
        peer_store_handle,
    );
    net_config.add_notification_protocol(grandpa_protocol_config);
    let trusted_checkpoint = warp::trusted_checkpoint(config.chain_spec.as_ref())?;
    let warp_sync_config = warp_sync_provider(
        genesis_hash,
        config.chain_spec.chain_type(),
        backend.clone(),
        grandpa_link.shared_authority_set().clone(),
        trusted_checkpoint,
    );

    let (network, _system_rpc_tx, _tx_handler_controller, sync_service) =
        sc_service::build_network(sc_service::BuildNetworkParams {
            config: &config,
            net_config,
            client: client.clone(),
            transaction_pool: transaction_pool.clone(),
            spawn_handle: task_manager.spawn_handle(),
            import_queue: import.queue,
            block_announce_validator_builder: None,
            warp_sync_config: Some(warp_sync_config),
            block_relay: None,
            metrics,
        })?;

    if mechanism == Mechanism::Aura {
        consensus::spawn_babe_switch(&task_manager, client.clone(), sync_service.clone(), babe_switch)?;
    }

    // What sc-service's `spawn_tasks` would start that a node needs: the pool's view of new and
    // finalized blocks (so it drops what they include), and the informant's progress lines.
    task_manager.spawn_handle().spawn(
        "txpool-notifications",
        Some("transaction-pool"),
        sc_transaction_pool::notification_future(client.clone(), transaction_pool.clone()),
    );
    task_manager.spawn_handle().spawn(
        "informant",
        None,
        sc_informant::build(client.clone(), network.clone(), sync_service.clone()),
    );
    // Keys are never used: nothing is authored or signed.
    drop(keystore_container);

    let grandpa_voter = sc_consensus_grandpa::run_grandpa_voter(sc_consensus_grandpa::GrandpaParams {
        config: sc_consensus_grandpa::Config {
            gossip_duration: Duration::from_millis(333),
            justification_generation_period: GRANDPA_JUSTIFICATION_PERIOD,
            name: Some(config.network.node_name.clone()),
            observer_enabled: false,
            // Not an authority: no keys, so it follows the votes it sees.
            keystore: None,
            local_role: config.role,
            telemetry: None,
            protocol_name: grandpa_protocol_name,
        },
        link: grandpa_link,
        network: network.clone(),
        sync: sync_service.clone(),
        notification_service: grandpa_notification_service,
        voting_rule: sc_consensus_grandpa::VotingRulesBuilder::default().build(),
        prometheus_registry: None,
        shared_voter_state: sc_consensus_grandpa::SharedVoterState::empty(),
        telemetry: None,
        offchain_tx_pool_factory: OffchainTransactionPoolFactory::new(transaction_pool),
    })?;
    task_manager.spawn_essential_handle().spawn_blocking("grandpa-voter", None, grandpa_voter);

    Ok(Running { task_manager, client, sync: sync_service, _babe_worker: import.babe_worker })
}
