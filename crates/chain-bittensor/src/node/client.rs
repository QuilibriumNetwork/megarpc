//! The client's types, as subtensor's node has them (node/src/client.rs).

use node_subtensor_runtime::{RuntimeApi, opaque::Block};
use sc_executor::WasmExecutor;

pub type FullBackend = sc_service::TFullBackend<Block>;
pub type FullClient = sc_service::TFullClient<Block, RuntimeApi, RuntimeExecutor>;
pub type FullSelectChain = sc_consensus::LongestChain<FullBackend, Block>;
pub type GrandpaBlockImport = sc_consensus_grandpa::GrandpaBlockImport<FullBackend, Block, FullClient, FullSelectChain>;

/// The host functions the runtime may call. Benchmarking's are always there: the genesis state
/// was built with them (they do nothing unless the runtime was built for benchmarks).
pub type HostFunctions = (
    sp_io::SubstrateHostFunctions,
    frame_benchmarking::benchmarking::HostFunctions,
    sp_crypto_ec_utils::bls12_381::host_calls::HostFunctions,
    cumulus_primitives_proof_size_hostfunction::storage_proof_size::HostFunctions,
);
pub type RuntimeExecutor = WasmExecutor<HostFunctions>;
