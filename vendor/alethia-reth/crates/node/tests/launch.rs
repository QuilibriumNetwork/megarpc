//! Launches a [`TaikoNode`] on reth v2.7.0 and drives its engine API and Taiko RPC namespaces.
//!
//! The RPC wiring mirrors upstream alethia-reth's `bin/alethia-reth/src/main.rs`, which this port
//! does not carry: `taiko_` is merged into the configured public transports and `taikoAuth_` into
//! the authenticated endpoint. The database is opened with [`TaikoTables`], as upstream's CLI does.
#![allow(missing_docs)]

use std::sync::Arc;

use alethia_reth_node::{
    TaikoNode,
    chainspec::TAIKO_DEVNET,
    db::tables::TaikoTables,
    primitives::payload::attributes::RpcL1Origin,
    rpc::{
        engine::api::TAIKO_ENGINE_CAPABILITIES,
        eth::{
            auth::{TaikoAuthExt, TaikoAuthExtApiServer},
            eth::{TaikoExt, TaikoExtApiServer},
        },
    },
};
use alloy_primitives::{B256, U256};
use alloy_rpc_types_engine::{ForkchoiceState, ForkchoiceUpdated, PayloadStatusEnum};
use jsonrpsee::{core::client::ClientT, rpc_params};
use reth_chainspec::EthChainSpec;
use reth_db::mdbx::{DatabaseArguments, init_db_for};
use reth_node_api::FullNodeComponents;
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_node_core::{
    args::{DatadirArgs, NetworkArgs, RpcServerArgs},
    dirs::MaybePlatformPath,
    node_config::NodeConfig,
};
use reth_rpc::eth::EthApiTypes;
use reth_tasks::Runtime;

#[tokio::test(flavor = "multi_thread")]
async fn taiko_node_launches_and_serves_engine_and_taiko_rpc() -> eyre::Result<()> {
    let datadir = tempfile::tempdir()?;
    let chain_spec = TAIKO_DEVNET.clone();
    let genesis_hash = chain_spec.genesis_hash();

    let mut network = NetworkArgs::default();
    network.discovery.disable_discovery = true;
    let config = NodeConfig::new(chain_spec)
        .with_datadir_args(DatadirArgs {
            datadir: MaybePlatformPath::from(datadir.path().to_path_buf()),
            ..Default::default()
        })
        .with_network(network)
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
        .with_unused_ports();
    let database = init_db_for::<_, TaikoTables>(datadir.path().join("db"), DatabaseArguments::test())?;

    let NodeHandle { node, node_exit_future: _ } = NodeBuilder::new(config)
        .with_database(Arc::new(database))
        .with_launch_context(Runtime::test())
        .node(TaikoNode)
        .extend_rpc_modules(move |ctx| {
            let provider = ctx.node().provider().clone();

            // Extend the RPC modules with `taiko_` namespace RPCs extensions.
            let taiko_rpc_ext = TaikoExt::new(provider.clone());
            ctx.modules.merge_configured(taiko_rpc_ext.into_rpc())?;

            // Extend the RPC modules with `taikoAuth_` namespace RPCs extensions.
            let taiko_auth_rpc_ext = TaikoAuthExt::new(
                provider,
                ctx.node().pool().clone(),
                ctx.registry.eth_api().converter().clone(),
                ctx.node().evm_config().clone(),
            );
            ctx.auth_module.merge_auth_methods(taiko_auth_rpc_ext.into_rpc())?;

            Ok(())
        })
        .launch_with_debug_capabilities()
        .await?;

    let auth = node.auth_server_handle().http_client();
    let http = node.rpc_server_handle().http_client().expect("http rpc is enabled");

    // The Taiko engine API replaces reth's engine module.
    let mut capabilities: Vec<String> =
        auth.request("engine_exchangeCapabilities", rpc_params![Vec::<String>::new()]).await?;
    capabilities.sort_unstable();
    let mut expected = TAIKO_ENGINE_CAPABILITIES.to_vec();
    expected.sort_unstable();
    assert_eq!(capabilities, expected);

    // The engine tree accepts the genesis block as head.
    let state = ForkchoiceState {
        head_block_hash: genesis_hash,
        safe_block_hash: genesis_hash,
        finalized_block_hash: genesis_hash,
    };
    let updated: ForkchoiceUpdated =
        auth.request("engine_forkchoiceUpdatedV2", rpc_params![state, Option::<()>::None]).await?;
    assert_eq!(updated.payload_status.status, PayloadStatusEnum::Valid);

    // `taikoAuth_` writes and `taiko_` reads the Taiko tables.
    let l1_origin = RpcL1Origin {
        block_id: U256::ZERO,
        l2_block_hash: genesis_hash,
        l1_block_height: Some(U256::from(7)),
        l1_block_hash: Some(B256::repeat_byte(0x11)),
        build_payload_args_id: [0; 8],
        is_forced_inclusion: false,
        signature: [0; 65],
    };
    let _: Option<RpcL1Origin> = auth.request("taikoAuth_updateL1Origin", rpc_params![l1_origin.clone()]).await?;
    let _: U256 = auth.request("taikoAuth_setHeadL1Origin", rpc_params![U256::ZERO]).await?;
    let head: Option<RpcL1Origin> = http.request("taiko_headL1Origin", rpc_params![]).await?;
    assert_eq!(head, Some(l1_origin));

    Ok(())
}
