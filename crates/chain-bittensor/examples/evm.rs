//! Prints the EVM as megarpc's index and API read it, to compare with an EVM RPC node's answers:
//! starts the node (warp) on `datadir`, waits until it follows the chain, then prints a JSON line
//! for each of the last `--blocks` finalized blocks' EVM block (as the index takes it), and, at
//! the newest of them, each address those blocks name with its balance (`eth_getBalance`'s) and,
//! for each token whose logs they carry, its `balanceOf` answer (`eth_call`'s).
//!
//! ```sh
//! cargo run --release -p megarpc-chain-bittensor --example evm -- <datadir> [--blocks <n>] [--port <p>]
//! ```

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, Bytes};
use eyre::eyre;
use megarpc_chain_bittensor::evm::{self, EvmState, EvmStatus};
use megarpc_chain_bittensor::node::{Node, NodeSettings, Sync, tap::Tap};
use megarpc_store::ChainStore;
use megarpc_types::{BlockRef, CallOutcome, ChainBackend, ChainId, ContractCaller};
use sc_client_api::HeaderBackend;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || eyre!("usage: evm <datadir> [--blocks <n>] [--port <p>]");
    let [datadir, rest @ ..] = &args[..] else { return Err(usage()) };
    let flag = |name: &str| rest.iter().position(|a| a == name).and_then(|i| rest.get(i + 1));
    let count: u32 = flag("--blocks").map_or(Ok(300), |s| s.parse())?;
    let port: u16 = flag("--port").map_or(Ok(30333), |s| s.parse())?;
    let node = Node::start(
        NodeSettings {
            chain_id: ChainId::BITTENSOR,
            datadir: datadir.into(),
            sync: Sync::Warp,
            p2p_port: port,
            bootnodes: Vec::new(),
            discovery: true,
            in_peers: 8,
            out_peers: 16,
            threads: 4,
            trie_cache_mb: 256,
        },
        Tap::new(false),
    )?;
    let handles = loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let status = node.status();
        if status.peers > 0
            && !status.major_syncing
            && status.finalized > 0
            && let Some(h) = node.handles()
        {
            break h;
        }
    };
    let client = handles.client.clone();
    let finalized = client.info().finalized_number;
    let chain = ChainId::evm(964);
    let dir = tempfile::tempdir()?;
    let store = Arc::new(ChainStore::open(chain, dir.path().join("hot"), dir.path().join("cold.db"), 8)?);
    let state = EvmState::new(chain, node.cell(), store, Arc::new(EvmStatus::default()), Arc::default());

    let (mut owners, mut tokens) = (BTreeSet::new(), BTreeSet::new());
    for number in finalized.saturating_sub(count - 1)..=finalized {
        // A warp-synced node has the blocks from where it landed.
        let Some(hash) = client.hash(number)? else { continue };
        let parent = client.header(hash)?.ok_or_else(|| eyre!("no header {number}"))?.parent_hash;
        let Some(data) = evm::read(&client, hash, parent) else {
            return Err(eyre!("block {number} has no EVM data"));
        };
        let block = evm::executed_block(chain, &data);
        for tx in &block.txs {
            owners.insert(tx.from);
            owners.extend(tx.to);
            for log in &tx.logs {
                tokens.insert(log.address);
                // Transfer's indexed parties.
                for topic in log.topics.iter().skip(1).take(2) {
                    if topic.0[..12] == [0; 12] {
                        owners.insert(Address::from_slice(&topic.0[12..]));
                    }
                }
            }
        }
        println!("{}", serde_json::json!({ "kind": "block", "block": block }));
    }
    let at = BlockRef::Number(u64::from(finalized));
    for owner in &owners {
        let balance = state.native_balance(*owner, at).await?;
        println!(
            "{}",
            serde_json::json!({ "kind": "balance", "block": finalized, "address": owner, "balance": balance.balance })
        );
        for token in &tokens {
            // balanceOf(owner)
            let mut data = hex_literal::hex!("70a08231").to_vec();
            data.extend_from_slice(&[0; 12]);
            data.extend_from_slice(owner.as_slice());
            let outcome = state.call(*token, Bytes::from(data), at).await?;
            let (ok, out) = match outcome {
                CallOutcome::Success(b) => (true, b),
                CallOutcome::Revert(b) => (false, b),
            };
            println!(
                "{}",
                serde_json::json!({ "kind": "call", "block": finalized, "token": token, "owner": owner, "success": ok, "output": out })
            );
        }
    }
    drop(handles);
    node.shutdown();
    Ok(())
}
