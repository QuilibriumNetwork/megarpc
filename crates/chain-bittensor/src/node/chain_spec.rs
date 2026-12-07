//! Bittensor's chain specs, as subtensor ships them (vendor/subtensor/chainspecs): finney's and
//! the testnet's raw genesis, with their code substitutes and trusted GRANDPA checkpoints.

use megarpc_types::ChainId;
use node_subtensor_runtime::Block;
use sc_chain_spec_derive::ChainSpecExtension;
use serde::{Deserialize, Serialize};

/// subtensor's chain spec extensions (node/src/chain_spec/mod.rs).
#[derive(Default, Clone, Serialize, Deserialize, ChainSpecExtension)]
#[serde(rename_all = "camelCase")]
pub struct Extensions {
    pub fork_blocks: sc_client_api::ForkBlocks<Block>,
    pub bad_blocks: sc_client_api::BadBlocks<Block>,
    pub grandpa_warp_sync_checkpoint: GrandpaWarpSyncCheckpointExtension,
}

/// A trusted GRANDPA authority set to warp sync from: a finalized header that schedules an
/// authority change, and the set it schedules (both SCALE, as hex).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrandpaWarpSyncCheckpoint {
    pub finalized_block_header: String,
    pub grandpa_authority_set: String,
}

pub type GrandpaWarpSyncCheckpointExtension = Option<GrandpaWarpSyncCheckpoint>;

pub type ChainSpec = sc_service::GenericChainSpec<Extensions>;

const FINNEY: &[u8] = include_bytes!("../../../../vendor/subtensor/chainspecs/raw_spec_finney.json");
const TESTNET: &[u8] = include_bytes!("../../../../vendor/subtensor/chainspecs/raw_spec_testfinney.json");

/// The chain spec of a Bittensor network.
pub fn load(chain_id: ChainId) -> Result<ChainSpec, String> {
    let raw = match chain_id {
        ChainId::BITTENSOR => FINNEY,
        ChainId::BITTENSOR_TESTNET => TESTNET,
        other => return Err(format!("chain {other} isn't a Bittensor network")),
    };
    ChainSpec::from_json_bytes(raw)
}
