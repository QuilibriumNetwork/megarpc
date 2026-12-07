//! Node builder setup tests.

use reth_db::test_utils::create_test_rw_db;
use reth_node_api::{FullNodeComponents, NodeTypesWithDBAdapter};
use reth_node_builder::{Node, NodeBuilder, NodeConfig};
use reth_optimism_chainspec::OP_MAINNET;
use reth_optimism_node::{OpNode, args::RollupArgs};
use reth_provider::providers::BlockchainProvider;

#[test]
fn test_basic_setup() {
    // parse CLI -> config
    let config = NodeConfig::new(OP_MAINNET.clone());
    let db = create_test_rw_db();
    let args = RollupArgs::default();
    let op_node = OpNode::new(args);
    let _builder = NodeBuilder::new(config)
        .with_database(db)
        .with_types_and_provider::<OpNode, BlockchainProvider<NodeTypesWithDBAdapter<OpNode, _>>>()
        .with_components(op_node.components())
        .with_add_ons(op_node.add_ons())
        .on_component_initialized(move |ctx| {
            let _provider = ctx.provider();
            Ok(())
        })
        .on_node_started(|_full_node| Ok(()))
        .on_rpc_started(|_ctx, handles| {
            let _client = handles.rpc.http_client();
            Ok(())
        })
        .extend_rpc_modules(|ctx| {
            let _ = ctx.config();
            let _ = ctx.node().provider();

            Ok(())
        })
        .check_launch();
}

// megarpc: upstream's `test_setup_custom_precompiles` plugs a custom alloy-evm factory (revm
// precompiles) into the executor builder; the EVM factory here is op-revm on evm2, which has no
// such seam.
