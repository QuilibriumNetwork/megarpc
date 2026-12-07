//! Imports the start of Arbitrum One's Classic history into a fresh store, as the node's legacy
//! import does (every block checked against its header and linked to its parent), then checks
//! what it summed against Nitro's genesis state in a node datadir that holds it:
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example legacy_import -- \
//!     <reth datadir> <store dir> <freezer dir | archive rpc,...> <until block>
//!
//! A partial history doesn't add up to Nitro's state, so the check's corrections here only show
//! that the calls run; the node imports to Nitro's genesis before checking.

use std::sync::Arc;
use std::time::Instant;

use eyre::{Result, eyre};
use megarpc_chain_arbitrum::nitro_genesis;
use megarpc_chain_arbitrum::spec::ArbChainSpec;
use megarpc_config::{Config, LegacyConfig};
use megarpc_node_core::{launch, legacy};
use megarpc_store::ChainStore;
use megarpc_types::ChainId;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [datadir, store_dir, rpcs, until] = args.as_slice() else {
        return Err(eyre!(
            "usage: legacy_import <reth datadir> <store dir> <freezer dir | archive rpc,...> <until block>"
        ));
    };
    let until: u64 = until.parse()?;
    let yaml = format!(
        "chains:\n  - chain_id: 42161\n    execution:\n      datadir: {datadir}\n      head: {{ source: native }}\n      l1: {{ rpc: https://eth.drpc.org }}\n"
    );
    let config = Config::parse(&yaml)?;
    let chain = &config.chains[0];
    let exec = chain.execution.as_ref().expect("configured above");
    let spec = ArbChainSpec::for_chain(42161).ok_or_else(|| eyre!("no spec for Arbitrum One"))?;
    let nitro = spec.nitro_genesis.clone().ok_or_else(|| eyre!("Arbitrum One starts at Nitro's genesis"))?;
    let node_config = launch::node_config(chain, exec, spec.clone())?;
    let db = launch::open_database(&node_config)?;
    let runtime = launch::runtime(exec)?;
    let (history, caller) = nitro_genesis::legacy_parts(&node_config, &db, &runtime, &nitro)?;

    let store_dir = std::path::Path::new(store_dir);
    let store = Arc::new(ChainStore::open(ChainId::evm(42161), store_dir.join("hot"), store_dir.join("cold.db"), 64)?);
    let batch = std::env::var("BATCH").ok().and_then(|b| b.parse().ok()).unwrap_or(10);
    let concurrency = std::env::var("CONCURRENCY").ok().and_then(|c| c.parse().ok()).unwrap_or(4);
    // A directory is a freezer to read; otherwise RPCs, comma-separated.
    let cfg = if std::path::Path::new(rpcs).is_dir() {
        LegacyConfig { rpcs: Vec::new(), freezer: Some(rpcs.into()), batch, concurrency }
    } else {
        LegacyConfig { rpcs: rpcs.split(',').map(str::to_owned).collect(), freezer: None, batch, concurrency }
    };
    let started = Instant::now();
    legacy::import_until(&history, &cfg, store.clone(), caller.clone(), until).await?;
    let head = store.hot().sync_state()?.ok_or_else(|| eyre!("nothing imported"))?;
    println!("imported to block {} ({}) in {:.0}s", head.last_block, head.last_hash, started.elapsed().as_secs_f64());

    let started = Instant::now();
    let report = legacy::check_first_state(&store, caller.as_ref(), nitro.number).await?;
    println!(
        "checked {} positions against Nitro's genesis state in {:.0}s: {} differ, {} tokens to state",
        report.checked,
        started.elapsed().as_secs_f64(),
        report.corrected,
        report.to_state.len()
    );
    Ok(())
}
