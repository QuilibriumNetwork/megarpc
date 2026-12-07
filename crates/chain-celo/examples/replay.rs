//! Re-executes real Celo L2 blocks with megarpc's Celo executor (OP's, ported to evm2, with Celo's
//! fee abstraction, token duality and fees) on their parents' state read from an archive RPC, and
//! compares each outcome with the chain's: the block's gas, DA footprint, receipts root and logs
//! bloom, every receipt (a CIP-64 receipt's base fee too), and every changed account's balance,
//! nonce, code and storage.
//!
//!   cargo run --release -p megarpc-chain-celo --example replay -- <archive-rpc> <block>...
//!
//! `CELO_CHAIN_ID=11142220` replays Celo Sepolia.

use alloy_consensus::{BlockHeader, Header, TxReceipt, proofs::calculate_receipt_root};
use alloy_eips::Typed2718;
use alloy_op_evm::{OpBlockExecutionCtx, OpReceiptBuilder, PostExecMode, evm_env_for_op_block};
use alloy_op_hardforks::OpHardforks;
use alloy_primitives::{Address, B256, Bloom, Bytes, KECCAK256_EMPTY, U64, U256, keccak256};
use alloy_rpc_types_eth::BlockTransactions;
use eyre::{Result, eyre};
use megarpc_node_core::{replay::RpcState, rpc::JsonRpc};
use celo_alloy_consensus::{CeloReceiptEnvelope, CeloTxEnvelope};
use reth_evm::{BlockExecutor, BlockExecutorFactory};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use tokio::runtime::Handle;

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();
    let mut args = std::env::args().skip(1);
    let usage = || eyre!("usage: replay <archive-rpc> <block>...");
    let rpc = JsonRpc::new([args.next().ok_or_else(usage)?]);
    let blocks = args.map(|b| b.parse::<u64>()).collect::<Result<Vec<_>, _>>()?;
    let runtime = tokio::runtime::Runtime::new()?;
    let handle = runtime.handle();

    let chain_id = std::env::var("CELO_CHAIN_ID").ok().and_then(|c| c.parse().ok()).unwrap_or(42220);
    let chain = std::sync::Arc::new(
        megarpc_chain_celo::chainspec::CeloChain::for_chain(chain_id).ok_or_else(|| eyre!("chain {chain_id} isn't Celo"))?,
    );
    let factory = megarpc_chain_celo::executor::CeloBlockExecutorFactory::new(chain.clone());
    let forks = chain.op_forks();
    let mut clean = true;
    for number in blocks {
        let (header, txs) = runtime.block_on(fetch_block(&rpc, number))?;
        let report = replay(&factory, chain_id, &rpc, handle, &header, &txs)?;
        let Report { transactions, deposits, accounts, slots, mismatches } = &report;
        let verdict = if mismatches.is_empty() { "matches" } else { "DIFFERS" };
        println!(
            "block {number} ({:?}): {verdict} ({transactions} txs, {deposits} deposits, {accounts} accounts, {slots} slots checked)",
            alloy_op_evm::spec(forks.clone(), &header)
        );
        for m in mismatches {
            println!("  {m}");
        }
        clean &= mismatches.is_empty();
    }
    if !clean {
        eyre::bail!("blocks differ from the chain");
    }
    Ok(())
}

/// What a replay checked, and every difference from the chain.
#[derive(Debug, Default)]
struct Report {
    transactions: usize,
    deposits: usize,
    accounts: usize,
    slots: usize,
    mismatches: Vec<String>,
}

type Recovered = alloy_consensus::transaction::Recovered<CeloTxEnvelope>;

fn replay(
    factory: &megarpc_chain_celo::executor::CeloBlockExecutorFactory,
    chain_id: u64,
    rpc: &JsonRpc,
    handle: &Handle,
    header: &Header,
    txs: &[Recovered],
) -> Result<Report> {
    let number = header.number();
    let state = RpcState::new(rpc.clone(), handle.clone(), number - 1);
    let env = evm_env_for_op_block(header, factory.op().spec(), chain_id);
    let evm = factory.evm_with_database(state, env);
    let ctx = OpBlockExecutionCtx {
        parent_hash: header.parent_hash,
        no_user_tx_activation_block: false,
        parent_beacon_block_root: header.parent_beacon_block_root,
        extra_data: header.extra_data.clone(),
        post_exec_mode: PostExecMode::Disabled,
    };
    let mut executor = factory.create_executor(evm, ctx);
    executor.apply_pre_execution_changes()?;
    for tx in txs {
        executor.execute_transaction(tx.as_recovered_ref())?;
    }
    let output = executor.finish()?;

    let mut report = Report {
        transactions: txs.len(),
        deposits: txs.iter().filter(|tx| tx.ty() == 0x7E).count(),
        ..Default::default()
    };
    let mut mismatch = |what: String| report.mismatches.push(what);

    // The block's commitments.
    if output.result.gas_used != header.gas_used() {
        mismatch(format!("gas used {} (header {})", output.result.gas_used, header.gas_used()));
    }
    if Some(output.result.blob_gas_used) != header.blob_gas_used().or(Some(0)) {
        mismatch(format!(
            "blob gas used (DA footprint) {} (header {:?})",
            output.result.blob_gas_used,
            header.blob_gas_used()
        ));
    }
    let receipts: &[CeloReceiptEnvelope] = &output.result.receipts;
    // From Regolith until Canyon, op-geth and op-erigon left the deposit nonce out of the receipt
    // root's encoding (op-reth's `calculate_receipt_root_optimism`).
    let timestamp = header.timestamp();
    let spec = factory.op().spec();
    let receipts_root =
        if spec.is_regolith_active_at_timestamp(timestamp) && !spec.is_canyon_active_at_timestamp(timestamp) {
            let mut stripped = receipts.to_vec();
            for receipt in &mut stripped {
                factory.op().receipt_builder().strip_deposit_nonce(receipt);
            }
            calculate_receipt_root(&stripped)
        } else {
            calculate_receipt_root(receipts)
        };
    if receipts_root != header.receipts_root() {
        mismatch(format!("receipts root {receipts_root} (header {})", header.receipts_root()));
    }
    let bloom = receipts.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.bloom());
    if bloom != header.logs_bloom() {
        mismatch("logs bloom".to_owned());
    }

    // Each receipt, against the chain's.
    let expected: Vec<RpcReceipt> =
        match handle.block_on(call(rpc, "eth_getBlockReceipts", json!([format!("{number:#x}")]))) {
            Ok(Some(receipts)) => receipts,
            // Some public endpoints refuse `eth_getBlockReceipts`: read them one by one.
            _ => txs
                .iter()
                .map(|tx| {
                    handle
                        .block_on(call(rpc, "eth_getTransactionReceipt", json!([tx.tx_hash()])))?
                        .ok_or_else(|| eyre!("no receipt for {}", tx.tx_hash()))
                })
                .collect::<Result<_>>()?,
        };
    if expected.len() != receipts.len() {
        mismatch(format!("{} receipts (chain {})", receipts.len(), expected.len()));
    }
    for (index, (ours, chain)) in receipts.iter().zip(&expected).enumerate() {
        compare_receipt(&mut mismatch, index, ours, chain);
    }
    if receipts_root != header.receipts_root() {
        // Diagnostic: the root with the chain's deposit nonces in our receipts.
        let mut theirs = receipts.to_vec();
        for (ours, chain) in theirs.iter_mut().zip(&expected) {
            if let CeloReceiptEnvelope::Deposit(deposit) = ours {
                deposit.receipt.deposit_nonce = chain.deposit_nonce.map(|n| n.to::<u64>());
            }
        }
        let root = calculate_receipt_root(&theirs);
        let verdict = if root == header.receipts_root() { "matches" } else { "differs too" };
        mismatch(format!("(with the chain's deposit nonces the receipts root {verdict})"));
    }

    // Every account the block changed, against the chain's state after it.
    let at = format!("{number:#x}");
    let mut accounts = 0;
    let mut slots = 0;
    for (address, account) in &output.state.state {
        accounts += 1;
        let (balance, nonce) = account.info.as_ref().map_or((U256::ZERO, 0), |info| (info.balance, info.nonce));
        let chain_balance: U256 =
            handle.block_on(call(rpc, "eth_getBalance", json!([address, at])))?.unwrap_or_default();
        let chain_nonce: U64 =
            handle.block_on(call(rpc, "eth_getTransactionCount", json!([address, at])))?.unwrap_or_default();
        if balance != chain_balance {
            mismatch(format!("{address}: balance {balance} (chain {chain_balance})"));
        }
        if nonce != chain_nonce.to::<u64>() {
            mismatch(format!("{address}: nonce {nonce} (chain {chain_nonce})"));
        }
        let code_hash = account.info.as_ref().map_or(KECCAK256_EMPTY, |info| info.code_hash);
        let chain_code: Bytes = handle.block_on(call(rpc, "eth_getCode", json!([address, at])))?.unwrap_or_default();
        if code_hash != keccak256(&chain_code) {
            mismatch(format!("{address}: code hash {code_hash} (chain {})", keccak256(&chain_code)));
        }
        for (slot, value) in &account.storage {
            slots += 1;
            let ours = value.present_value();
            let chain: U256 = handle
                .block_on(call(rpc, "eth_getStorageAt", json!([address, B256::from(*slot), at])))?
                .unwrap_or_default();
            if ours != chain {
                mismatch(format!("{address}[{slot:#x}]: {ours} (chain {chain})"));
            }
        }
    }
    report.accounts = accounts;
    report.slots = slots;
    Ok(report)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcReceipt {
    status: Option<U64>,
    cumulative_gas_used: U64,
    logs: Vec<RpcLog>,
    deposit_nonce: Option<U64>,
    deposit_receipt_version: Option<U64>,
    /// A CIP-64 receipt's base fee (in its fee currency).
    base_fee: Option<alloy_primitives::U128>,
}

#[derive(Deserialize)]
struct RpcLog {
    address: Address,
    topics: Vec<B256>,
    data: Bytes,
}

fn compare_receipt(mismatch: &mut impl FnMut(String), index: usize, ours: &CeloReceiptEnvelope, chain: &RpcReceipt) {
    let mut differ = |what: String| mismatch(format!("tx {index}: {what}"));
    if let Some(status) = chain.status
        && ours.status() != !status.is_zero()
    {
        differ(format!("status {} (chain {status})", ours.status()));
    }
    if ours.cumulative_gas_used() != chain.cumulative_gas_used.to::<u64>() {
        differ(format!("cumulative gas {} (chain {})", ours.cumulative_gas_used(), chain.cumulative_gas_used));
    }
    if let CeloReceiptEnvelope::Deposit(deposit) = ours {
        let nonce = deposit.receipt.deposit_nonce;
        if nonce != chain.deposit_nonce.map(|n| n.to::<u64>()) {
            differ(format!("deposit nonce {nonce:?} (chain {:?})", chain.deposit_nonce));
        }
        let version = deposit.receipt.deposit_receipt_version;
        if version != chain.deposit_receipt_version.map(|v| v.to::<u64>()) {
            differ(format!("deposit receipt version {version:?} (chain {:?})", chain.deposit_receipt_version));
        }
    }
    if let CeloReceiptEnvelope::Cip64(receipt) = ours {
        let ours = receipt.receipt.base_fee;
        if ours != chain.base_fee.map(|fee| fee.to::<u128>()) {
            differ(format!("CIP-64 base fee {ours:?} (chain {:?})", chain.base_fee));
        }
    }
    let logs = ours.logs();
    if logs.len() != chain.logs.len() {
        differ(format!("{} logs (chain {})", logs.len(), chain.logs.len()));
        return;
    }
    for (i, (ours, chain)) in logs.iter().zip(&chain.logs).enumerate() {
        if ours.address != chain.address || ours.topics() != chain.topics.as_slice() || ours.data.data != chain.data {
            differ(format!("log {i} differs"));
        }
    }
}

/// Fetches a block's header (checked against its hash) and its transactions with their senders.
async fn fetch_block(rpc: &JsonRpc, number: u64) -> Result<(Header, Vec<Recovered>)> {
    let block: alloy_rpc_types_eth::Block<celo_alloy_rpc_types::CeloTransaction> =
        call(rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), true]))
            .await?
            .ok_or_else(|| eyre!("no block {number}"))?;
    let hash = block.header.hash;
    let header = block.header.inner;
    if header.hash_slow() != hash {
        return Err(eyre!("block {number} hashes to {} locally, {hash} on the RPC", header.hash_slow()));
    }
    let BlockTransactions::Full(txs) = block.transactions else {
        return Err(eyre!("block {number} came without its transactions"));
    };
    Ok((header, txs.into_iter().map(|tx| tx.inner.inner).collect()))
}

/// Calls `method`, retrying with backoff: public endpoints rate limit the many reads a block
/// needs.
async fn call<T: DeserializeOwned>(rpc: &JsonRpc, method: &str, params: serde_json::Value) -> Result<Option<T>> {
    let mut delay = std::time::Duration::from_millis(250);
    let mut attempt = 0;
    loop {
        match rpc.call(method, params.clone()).await {
            Ok(result) => return Ok(result),
            Err(_) if attempt < 12 => {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_secs(15));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}
