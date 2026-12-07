//! The two modes subtensor's node imports blocks in (node/src/consensus/{aura,babe}_consensus.rs),
//! for a node that imports and doesn't author:
//! - **BABE**, once the chain's runtime is on BABE: BABE's import queue over GRANDPA's block
//!   import, with Frontier's from the EVM's first block;
//! - **Aura**, while it isn't: the hybrid queue ([`hybrid`]) that takes Aura blocks and the
//!   first BABE ones, so a sync (warp sync above all) never has to restart midway; once the
//!   runtime is on BABE and syncing is done, the node is restarted in BABE mode, as upstream's.
//!
//! What upstream's modes also do (author blocks, serve BABE's RPC, give Frontier's RPC its
//! pending-block data) isn't ported.

mod hybrid;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fc_consensus::FrontierBlockImport;
use node_subtensor_runtime::opaque::Block;
use sc_client_api::{AuxStore, UsageProvider};
use sc_consensus::{BasicQueue, BoxBlockImport};
use sc_consensus_babe::BabeWorkerHandle;
use sc_network_sync::SyncingService;
use sc_service::{Configuration, TaskManager};
use sc_transaction_pool::TransactionPoolHandle;
use sc_transaction_pool_api::OffchainTransactionPoolFactory;
use sp_api::ProvideRuntimeApi;
use sp_consensus_aura::AuraApi;
use sp_consensus_aura::sr25519::AuthorityId as AuraAuthorityId;
use sp_consensus_babe::{AuthorityId as BabeAuthorityId, BabeConfiguration};
use sp_runtime::traits::Block as BlockT;

use super::client::{FullBackend, FullClient, GrandpaBlockImport};
use super::evm_import::ConditionalEVMBlockImport;
use super::tap::{Tap, TapBlockImport};

/// The mode the node imports blocks in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mechanism {
    Aura,
    Babe,
}

/// An import queue and the block import under it.
pub struct ImportQueue {
    pub queue: BasicQueue<Block>,
    pub block_import: BoxBlockImport<Block>,
    /// BABE's worker answers through this handle; it runs (as an essential task) only while the
    /// handle lives.
    pub babe_worker: Option<BabeWorkerHandle<Block>>,
}

const NOT_BABE: &str = "Unsupported or invalid BabeApi version";

/// Whether starting in BABE mode failed because the chain's runtime isn't on BABE yet.
pub fn not_on_babe(error: &sc_service::Error) -> bool {
    matches!(error, sc_service::Error::Client(sp_blockchain::Error::VersionInvalid(m)) if m == NOT_BABE)
}

/// Builds the import queue of `mechanism`, its block import tapped for the follower.
#[allow(clippy::too_many_arguments)]
pub fn build(
    mechanism: Mechanism,
    client: Arc<FullClient>,
    backend: Arc<FullBackend>,
    config: &Configuration,
    task_manager: &TaskManager,
    grandpa_block_import: GrandpaBlockImport,
    transaction_pool: Arc<TransactionPoolHandle<Block, FullClient>>,
    skip_history_backfill: bool,
    tap: Arc<Tap>,
) -> Result<ImportQueue, sc_service::Error> {
    match mechanism {
        Mechanism::Babe => {
            let configuration = sc_consensus_babe::configuration(&*client)?;
            // A zero slot duration is an Aura runtime's placeholder BABE API.
            if configuration.slot_duration == 0 {
                return Err(sc_service::Error::Client(sp_blockchain::Error::VersionInvalid(NOT_BABE.to_owned())));
            }
            let (babe_import, babe_link) =
                sc_consensus_babe::block_import(configuration, grandpa_block_import.clone(), client.clone())?;
            let block_import = TapBlockImport::new(
                ConditionalEVMBlockImport::new(
                    babe_import.clone(),
                    FrontierBlockImport::new(babe_import, client.clone()),
                    skip_history_backfill,
                ),
                client.clone(),
                tap,
            );
            let slot_duration = babe_link.config().slot_duration();
            let create_inherent_data_providers = move |_, ()| async move {
                let timestamp = sp_timestamp::InherentDataProvider::from_system_time();
                let slot = sp_consensus_babe::inherents::InherentDataProvider::from_timestamp_and_slot_duration(
                    *timestamp,
                    slot_duration,
                );
                Ok((slot, timestamp))
            };
            let (queue, babe_worker) = sc_consensus_babe::import_queue(sc_consensus_babe::ImportQueueParams {
                link: babe_link,
                block_import: block_import.clone(),
                justification_import: Some(Box::new(grandpa_block_import)),
                client,
                select_chain: sc_consensus::LongestChain::new(backend),
                create_inherent_data_providers,
                spawner: &task_manager.spawn_essential_handle(),
                registry: config.prometheus_registry(),
                telemetry: None,
                offchain_tx_pool_factory: OffchainTransactionPoolFactory::new(transaction_pool),
            })?;
            Ok(ImportQueue { queue, block_import: Box::new(block_import), babe_worker: Some(babe_worker) })
        }
        Mechanism::Aura => {
            let expected_babe_config = expected_babe_configuration(&*client)?;
            let hybrid_import = hybrid::HybridBlockImport::new(
                client.clone(),
                grandpa_block_import.clone(),
                expected_babe_config.clone(),
                skip_history_backfill,
            );
            let epoch_changes = hybrid_import.babe_link().epoch_changes().clone();
            let block_import = TapBlockImport::new(hybrid_import, client.clone(), tap);
            let slot_duration = sc_consensus_aura::slot_duration(&*client)?;
            let create_inherent_data_providers = move |_, ()| async move {
                let timestamp = sp_timestamp::InherentDataProvider::from_system_time();
                let slot = sp_consensus_aura::inherents::InherentDataProvider::from_timestamp_and_slot_duration(
                    *timestamp,
                    slot_duration,
                );
                Ok((slot, timestamp))
            };
            let queue = hybrid::import_queue(hybrid::HybridImportQueueParams {
                block_import: block_import.clone(),
                justification_import: Some(Box::new(grandpa_block_import)),
                client,
                create_inherent_data_providers,
                spawner: &task_manager.spawn_essential_handle(),
                registry: config.prometheus_registry(),
                check_for_equivocation: Default::default(),
                telemetry: None,
                compatibility_mode: sc_consensus_aura::CompatibilityMode::None,
                select_chain: sc_consensus::LongestChain::new(backend),
                babe_config: expected_babe_config,
                epoch_changes,
                offchain_tx_pool_factory: OffchainTransactionPoolFactory::new(transaction_pool),
            })
            .map_err::<sc_service::Error, _>(Into::into)?;
            Ok(ImportQueue { queue, block_import: Box::new(block_import), babe_worker: None })
        }
    }
}

/// In Aura mode: watches for the runtime moving to BABE once syncing is done (warp and state
/// sync both: switching during either breaks it), then sets `switch` and ends, an essential
/// task, which stops the service so the node starts again in BABE mode.
pub fn spawn_babe_switch(
    task_manager: &TaskManager,
    client: Arc<FullClient>,
    sync_service: Arc<SyncingService<Block>>,
    switch: Arc<AtomicBool>,
) -> Result<(), sc_service::Error> {
    let slot_duration = sc_consensus_aura::slot_duration(&*client)?;
    task_manager.spawn_essential_handle().spawn("babe-switch", None, async move {
        loop {
            if let Ok(c) = sc_consensus_babe::configuration(&*client) {
                let syncing = sync_service
                    .status()
                    .await
                    .is_ok_and(|status| status.warp_sync.is_some() || status.state_sync.is_some());
                if !c.authorities.is_empty() && !syncing {
                    tracing::info!("the Bittensor runtime is on BABE: restarting the node in BABE mode");
                    switch.store(true, Ordering::SeqCst);
                    break;
                }
            }
            tokio::time::sleep(slot_duration.as_duration()).await;
        }
    });
    Ok(())
}

/// What BABE's configuration will be at the first BABE block, for the hybrid queue to check the
/// first BABE blocks with (upstream's `get_expected_babe_configuration`).
fn expected_babe_configuration<B: BlockT, C>(client: &C) -> sp_blockchain::Result<BabeConfiguration>
where
    C: AuxStore + ProvideRuntimeApi<B> + UsageProvider<B>,
    C::Api: AuraApi<B, AuraAuthorityId>,
{
    let at_hash = if client.usage_info().chain.finalized_state.is_some() {
        client.usage_info().chain.best_hash
    } else {
        client.usage_info().chain.genesis_hash
    };
    let runtime_api = client.runtime_api();
    let authorities =
        runtime_api.authorities(at_hash)?.into_iter().map(|a| (BabeAuthorityId::from(a.into_inner()), 1)).collect();
    let slot_duration = runtime_api.slot_duration(at_hash)?.as_millis();
    let epoch_config = node_subtensor_runtime::BABE_GENESIS_EPOCH_CONFIG;
    Ok(BabeConfiguration {
        slot_duration,
        epoch_length: node_subtensor_runtime::EPOCH_DURATION_IN_SLOTS,
        c: epoch_config.c,
        authorities,
        randomness: Default::default(),
        allowed_slots: epoch_config.allowed_slots,
    })
}
