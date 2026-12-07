//! Re-executes real Polygon PoS mainnet blocks with megarpc's Bor executor on their parents'
//! state read from an archive RPC, with Heimdall's spans and state-sync records from its API,
//! and compares each outcome with the chain's: the block's gas, receipts root and logs bloom,
//! every receipt, the state syncs' logs (Bor's separate receipt before Madhugiri), and the
//! balance, nonce, code and storage of every account the block changed.
//!
//!   cargo run --release -p megarpc-chain-polygon --example replay -- <archive-rpc> <block>...
//!
//! `POLYGON_HEIMDALL` sets the Heimdall API (mainnet's public one by default).

use std::sync::Arc;

use alloy_consensus::proofs::calculate_transaction_root;
use alloy_consensus::transaction::{Recovered, SignerRecoverable};
use alloy_consensus::{EthereumTxEnvelope, Header, Sealed, TxEip4844};
use alloy_primitives::{Address, B256, keccak256};
use eyre::{Result, WrapErr, eyre};
use megarpc_chain_polygon::chainspec::{self, BorFork};
use megarpc_chain_polygon::executor::{
    BlockTimes, CollectedStateSyncs, PolygonBlockExecutorFactory, PolygonExecutionCtx, StateSyncs, evm_env,
};
use megarpc_chain_polygon::heimdall::{BlockingHeimdall, HeimdallClient, MAINNET_API};
use megarpc_chain_polygon::primitives::{PolygonTxEnvelope, StateSyncData, TxStateSync};
use megarpc_node_core::replay::{RpcReceipt, RpcState, call, compare_outcome};
use megarpc_node_core::rpc::JsonRpc;
use reth_evm::{BlockExecutor, BlockExecutorFactory};
use serde_json::{Value, json};
use tokio::runtime::Handle;

/// Block timestamps from the RPC.
#[derive(Debug)]
struct RpcTimes {
    rpc: JsonRpc,
    handle: Handle,
}

impl BlockTimes for RpcTimes {
    fn timestamp(&self, number: u64) -> Result<u64, String> {
        let block: Value = self
            .handle
            .block_on(call(&self.rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), false])))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no block {number}"))?;
        let time = block["timestamp"].as_str().ok_or("no timestamp")?;
        u64::from_str_radix(time.trim_start_matches("0x"), 16).map_err(|e| e.to_string())
    }
}

/// The hash Bor's RPC gives a block's state-sync receipt before Madhugiri (`GetDerivedBorTxHash`).
fn bor_tx_hash(number: u64, hash: B256) -> B256 {
    let mut key = b"matic-bor-receipt-".to_vec();
    key.extend_from_slice(&number.to_be_bytes());
    key.extend_from_slice(hash.as_slice());
    keccak256(key)
}

/// A block as the replay executes it.
struct Block {
    header: Header,
    hash: B256,
    txs: Vec<Recovered<PolygonTxEnvelope>>,
}

/// The block, without the state-sync transaction Bor's RPC appends to it before Madhugiri. From
/// Madhugiri a state-sync transaction is in the block, but the RPC omits its records: it stands
/// in with the chain's hash (what Bor checks Heimdall's records against), and the transactions
/// root is checked once the replay has them.
async fn fetch_block(rpc: &JsonRpc, number: u64) -> Result<Block> {
    let mut raw: Value = call(rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), true]))
        .await?
        .ok_or_else(|| eyre!("no block {number}"))?;
    let hash: B256 = serde_json::from_value(raw["hash"].clone())?;
    let bor_tx = bor_tx_hash(number, hash);
    let txs_json = raw["transactions"].as_array_mut().map(std::mem::take).unwrap_or_default();
    let mut txs = Vec::with_capacity(txs_json.len());
    for tx in txs_json {
        let tx_hash: B256 = serde_json::from_value(tx["hash"].clone())?;
        if tx_hash == bor_tx {
            continue;
        }
        if tx["type"].as_str() == Some("0x7f") {
            let placeholder = Sealed::new_unchecked(TxStateSync::default(), tx_hash);
            txs.push(Recovered::new_unchecked(PolygonTxEnvelope::StateSync(placeholder), Address::ZERO));
            continue;
        }
        let tx: alloy_rpc_types_eth::Transaction<EthereumTxEnvelope<TxEip4844>> =
            serde_json::from_value(tx).wrap_err("decoding a transaction")?;
        let tx = PolygonTxEnvelope::from(tx.inner.into_inner());
        let signer = tx.recover_signer().map_err(|e| eyre!("recovering a sender of block {number}: {e}"))?;
        txs.push(Recovered::new_unchecked(tx, signer));
    }
    let header: alloy_rpc_types_eth::Header = serde_json::from_value(raw).wrap_err("decoding the header")?;
    let header = header.inner;
    if header.hash_slow() != hash {
        return Err(eyre!("block {number} hashes to {} locally, {hash} on the RPC", header.hash_slow()));
    }
    Ok(Block { header, hash, txs })
}

/// The block's transactions with the state-sync transaction rebuilt from `syncs`.
fn transactions_root(block: &Block, syncs: &StateSyncs) -> B256 {
    let txs: Vec<PolygonTxEnvelope> = block
        .txs
        .iter()
        .map(|tx| match tx.inner() {
            PolygonTxEnvelope::StateSync(_) => {
                let records = syncs
                    .records
                    .iter()
                    .map(|r| StateSyncData { id: r.id, contract: r.contract, data: r.data.clone(), tx_hash: r.tx_hash })
                    .collect();
                PolygonTxEnvelope::StateSync(Sealed::new(TxStateSync { state_sync_data: records }))
            }
            tx => tx.clone(),
        })
        .collect();
    calculate_transaction_root(&txs)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();
    let mut args = std::env::args().skip(1);
    let usage = || eyre!("usage: replay <archive-rpc> <block>...");
    let rpc = JsonRpc::new([args.next().ok_or_else(usage)?]);
    let blocks = args.map(|b| b.parse::<u64>()).collect::<Result<Vec<_>, _>>()?;
    let runtime = tokio::runtime::Runtime::new()?;
    let handle = runtime.handle().clone();

    let chain = Arc::new(chainspec::mainnet()?);
    let heimdall_url = std::env::var("POLYGON_HEIMDALL").unwrap_or_else(|_| MAINNET_API.to_owned());
    let heimdall = BlockingHeimdall::new(HeimdallClient::new(heimdall_url), handle.clone());
    let syncs = CollectedStateSyncs::default();
    let factory = PolygonBlockExecutorFactory::new(chain.clone())
        .with_heimdall(Arc::new(heimdall))
        .with_block_times(Arc::new(RpcTimes { rpc: rpc.clone(), handle: handle.clone() }))
        .with_state_sync_sink(syncs.sink());

    let mut clean = true;
    for number in blocks {
        let block = runtime.block_on(fetch_block(&rpc, number))?;
        let header = &block.header;
        let state = RpcState::new(rpc.clone(), handle.clone(), number - 1);
        let evm = factory.evm_with_database(state, evm_env(&chain, header)?);
        let mut executor = factory.create_executor(evm, PolygonExecutionCtx::for_header(header, block.txs.len()));
        executor.apply_pre_execution_changes()?;
        for tx in &block.txs {
            executor.execute_transaction(tx.as_recovered_ref())?;
        }
        let output = executor.finish()?;

        let mut expected: Vec<RpcReceipt> = runtime
            .block_on(call(&rpc, "eth_getBlockReceipts", json!([format!("{number:#x}")])))?
            .ok_or_else(|| eyre!("no receipts for block {number}"))?;
        let bor_tx = bor_tx_hash(number, block.hash);
        let bor_receipt = expected.iter().position(|r| r.transaction_hash == bor_tx).map(|i| expected.remove(i));
        let bor_receipt_present = bor_receipt.is_some();
        let mut report = compare_outcome(&rpc, &handle, header, &output, &expected)?;

        // The transactions, with the state-sync transaction Heimdall's records make.
        let ours = syncs.get(number).unwrap_or_default();
        let root = transactions_root(&block, &ours);
        if root != header.transactions_root {
            report.mismatches.push(format!("transactions root {root} (header {})", header.transactions_root));
        }
        // Before Madhugiri, the state syncs' logs against Bor's state-sync receipt (after, they
        // are the state-sync transaction's receipt, which the receipts root covers).
        let madhugiri = chain.is_active(BorFork::Madhugiri, number);
        if madhugiri {
            if bor_receipt_present {
                report.mismatches.push("a separate state-sync receipt after Madhugiri".to_owned());
            }
        } else {
            let chain_logs = bor_receipt.map(|r| r.logs).unwrap_or_default();
            if ours.logs.len() != chain_logs.len() {
                report.mismatches.push(format!("{} state-sync logs (chain {})", ours.logs.len(), chain_logs.len()));
            } else {
                for (i, (a, b)) in ours.logs.iter().zip(&chain_logs).enumerate() {
                    if a.address != b.address || a.topics() != b.topics.as_slice() || a.data.data != b.data {
                        report.mismatches.push(format!("state-sync log {i} differs"));
                    }
                }
            }
        }
        let verdict = if report.mismatches.is_empty() { "matches" } else { "DIFFERS" };
        println!(
            "block {number} ({:?}): {verdict} ({} txs, {} state syncs, {} accounts, {} slots checked)",
            megarpc_chain_polygon::evm::PolygonSpecId::at(&chain, number),
            block.txs.len(),
            ours.records.len(),
            report.accounts,
            report.slots,
        );
        for m in &report.mismatches {
            println!("  {m}");
        }
        clean &= report.mismatches.is_empty();
    }
    if !clean {
        eyre::bail!("blocks differ from the chain");
    }
    Ok(())
}
