//! The block Mantle's node starts from (`execution.state_block`): its header, its state and the
//! history before it.
//!
//! The header comes once from the head RPCs, must hash to the hash they give, and is kept in the
//! datadir (`mantle-anchor.json`), so later starts need no RPC and a datadir keeps its genesis.
//! Its state comes from `execution.state_dump` on the first start: a reth datadir whose head it is
//! (Mantle's published snapshots), or op-reth's `init-state` input; either way its root must be the
//! header's. The history through it comes from the legacy import ([`crate::legacy`]).

use std::path::{Path, PathBuf};

use alloy_consensus::Header;
use alloy_primitives::B256;
use eyre::{WrapErr, bail, ensure, eyre};
use megarpc_node_core::rpc::JsonRpc;
use reth_db::DatabaseEnv;
use reth_node_core::node_config::NodeConfig;
use reth_optimism_chainspec::OpChainSpec;
use reth_primitives_traits::SealedHeader;
use reth_tasks::Runtime;


const ANCHOR_FILE: &str = "mantle-anchor.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct Kept {
    hash: B256,
    header: Header,
}

fn kept_path(datadir: &Path) -> PathBuf {
    datadir.join(ANCHOR_FILE)
}

/// Block `number`'s header: the datadir's, or the RPCs' (kept for later starts).
pub async fn header(chain_id: u64, datadir: &Path, rpc: &JsonRpc, number: u64) -> eyre::Result<SealedHeader<Header>> {
    let path = kept_path(datadir);
    if let Ok(bytes) = std::fs::read(&path) {
        let kept: Kept = serde_json::from_slice(&bytes).wrap_err_with(|| format!("reading {}", path.display()))?;
        ensure!(
            kept.header.number == number,
            "the datadir starts from block {}, not execution.state_block {number}: use a datadir of its own",
            kept.header.number
        );
        ensure!(kept.header.hash_slow() == kept.hash, "{} is damaged: its header doesn't hash to its hash", path.display());
        return Ok(SealedHeader::new(kept.header, kept.hash));
    }
    let rpc_header: alloy_rpc_types_eth::Header = rpc
        .call("eth_getBlockByNumber", serde_json::json!([format!("{number:#x}"), false]))
        .await?
        .ok_or_else(|| eyre!("the head RPCs have no block {number}"))?;
    let (hash, header) = (rpc_header.hash, rpc_header.inner);
    ensure!(header.number == number, "asked the RPCs for block {number}, got {}", header.number);
    ensure!(header.hash_slow() == hash, "block {number}'s header from the RPCs hashes to {}, not {hash}", header.hash_slow());
    // the node runs Mantle's v2 blocks (v1's are the legacy import's)
    let v2_start = crate::legacy::v2_start(chain_id);
    if number < v2_start {
        bail!("execution.state_block {number} is before Mantle's v2 genesis (block {v2_start}): the history before it is the legacy import's");
    }
    std::fs::create_dir_all(datadir).wrap_err_with(|| format!("creating {}", datadir.display()))?;
    std::fs::write(&path, serde_json::to_vec_pretty(&Kept { hash, header: header.clone() })?)
        .wrap_err_with(|| format!("writing {}", path.display()))?;
    Ok(SealedHeader::new(header, hash))
}

/// Imports the anchor's state into an empty datadir; a no-op once done. `source` is a reth
/// datadir whose head is the anchor (Mantle's published reth snapshots: their hashed state, which
/// keeps the accounts whose addresses no node knows), or a state dump (op-reth's `init-state`
/// input, which names every account by its address, so it can't hold those).
pub fn ensure_state(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    source: Option<&Path>,
    anchor: SealedHeader<Header>,
) -> eyre::Result<()> {
    if source.is_some_and(Path::is_dir) {
        return megarpc_chain_op::state_copy::import_datadir_with::<super::MantleNode>(
            config, db, runtime, source, anchor,
        );
    }
    megarpc_chain_op::bedrock::import_with::<super::MantleNode>(
        config,
        db,
        runtime,
        source,
        anchor,
        &megarpc_chain_op::bedrock::open_dump,
    )
}

/// Imports Mantle mainnet's history through the anchor into megarpc's index, checked against the
/// anchor's state the node holds; a no-op once done. Runs before the node starts, while the
/// anchor's state is its latest.
pub async fn import_legacy(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    anchor: &SealedHeader<Header>,
    legacy: &megarpc_config::LegacyConfig,
    store: std::sync::Arc<megarpc_store::ChainStore>,
) -> eyre::Result<()> {
    let chain_id = reth_chainspec::EthChainSpec::chain(&*config.chain).id();
    let chain = crate::legacy::history(chain_id, anchor.number, anchor.hash(), anchor.parent_hash, anchor.timestamp);
    let caller = std::sync::Arc::new(megarpc_node_core::StateCaller::new(
        reth_provider::providers::BlockchainProvider::new(megarpc_chain_op::bedrock::factory::<super::MantleNode>(
            config, db, runtime,
        )?)?,
        super::config::MantleEvmConfig::new(config.chain.clone()),
        anchor.number,
    ));
    // The caller holds the factory (the static files and RocksDB) until it's dropped here, before
    // the node opens them.
    megarpc_node_core::legacy::import(&chain, legacy, store, caller).await
}
