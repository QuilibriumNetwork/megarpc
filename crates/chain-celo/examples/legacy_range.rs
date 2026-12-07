//! Imports the start of Celo mainnet's L1 history (or blocks `from..until` of it, after an
//! earlier run into the same store) into a store, as the node's legacy import does: every block
//! checked by Celo L1's rules and linked to its parent, its transfers indexed. No node: state
//! calls (a token's kind) revert, so tokens are classified by their events alone.
//!
//!   cargo run --release -p megarpc-chain-celo --example legacy_range -- <store dir> <archive rpc,...> <until block>

use std::sync::Arc;
use std::time::Instant;

use alloy_primitives::{Address, Bytes};
use eyre::{Result, eyre};
use megarpc_config::LegacyConfig;
use megarpc_node_core::legacy;
use megarpc_store::ChainStore;
use megarpc_types::{BackendError, BlockRef, CallOutcome, ContractCaller};

/// No state: every call reverts.
struct NoState;

#[async_trait::async_trait]
impl ContractCaller for NoState {
    async fn call(&self, _to: Address, _data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        Ok(CallOutcome::Revert(Bytes::new()))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [store_dir, rpcs, until] = args.as_slice() else {
        return Err(eyre!("usage: legacy_range <store dir> <archive rpc,...> <until block>"));
    };
    let until: u64 = until.parse()?;
    let history = megarpc_chain_celo::legacy::mainnet_history();
    let store_dir = std::path::Path::new(store_dir);
    let store = Arc::new(ChainStore::open(history.chain_id, store_dir.join("hot"), store_dir.join("cold.db"), 64)?);
    let batch = std::env::var("BATCH").ok().and_then(|b| b.parse().ok()).unwrap_or(20);
    let concurrency = std::env::var("CONCURRENCY").ok().and_then(|c| c.parse().ok()).unwrap_or(4);
    let cfg = LegacyConfig { rpcs: rpcs.split(',').map(str::to_owned).collect(), freezer: None, batch, concurrency };
    let started = Instant::now();
    legacy::import_until(&history, &cfg, store.clone(), Arc::new(NoState), until).await?;
    let head = store.hot().sync_state()?.ok_or_else(|| eyre!("nothing imported"))?;
    println!(
        "imported to block {} ({}) in {:.0}s",
        head.last_block,
        head.last_hash,
        started.elapsed().as_secs_f64()
    );
    Ok(())
}
