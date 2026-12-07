//! Re-executing a real block on its parent's state read from an archive RPC,
//! and comparing the outcome with the chain's: the block's gas, receipts
//! root and logs bloom, every receipt, and the balance, nonce and storage
//! of every account the block changed. It checks a family's execution rules
//! on blocks a local node can't reach (recent history of a large chain).

use std::collections::HashMap;

use alloy_consensus::proofs::calculate_receipt_root;
use alloy_consensus::{BlockHeader, TxReceipt};
use alloy_primitives::{Address, B256, Bloom, Bytes, KECCAK256_EMPTY, U64, U256, keccak256};
use evm2::bytecode::Bytecode;
use evm2::evm::{AccountInfo, Database};
use eyre::{Result, eyre};
use reth_evm::{BlockExecutor, ConfigureEvm};
use reth_primitives_traits::{BlockTy, Receipt, RecoveredBlock};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio::runtime::Handle;

use crate::rpc::JsonRpc;

/// An error reading state from the RPC.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct RpcStateError(String);

/// The state after block `at`, read from an archive RPC as the EVM asks.
#[derive(Debug)]
pub struct RpcState {
    rpc: JsonRpc,
    handle: Handle,
    at: u64,
    codes: HashMap<B256, Bytecode>,
}

impl RpcState {
    /// Reads through `handle`, which must not be the caller's own runtime
    /// thread: the EVM runs synchronously and blocks on each read.
    pub fn new(rpc: JsonRpc, handle: Handle, at: u64) -> Self {
        Self { rpc, handle, at, codes: HashMap::new() }
    }

    fn get<T: DeserializeOwned>(&self, method: &str, params: serde_json::Value) -> Result<T, RpcStateError> {
        tracing::trace!(method, %params, "reading state");
        self.handle
            .block_on(call(&self.rpc, method, params))
            .map_err(|e| RpcStateError(format!("{e:#}")))?
            .ok_or_else(|| RpcStateError(format!("{method}: no result")))
    }

    fn tag(&self) -> String {
        format!("{:#x}", self.at)
    }
}

impl Database for RpcState {
    type Error = RpcStateError;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, RpcStateError> {
        let tag = self.tag();
        // The three reads at once.
        let (balance, nonce, code) = self.handle.block_on(async {
            tokio::join!(
                call::<U256>(&self.rpc, "eth_getBalance", json!([address, tag])),
                call::<U64>(&self.rpc, "eth_getTransactionCount", json!([address, tag])),
                call::<Bytes>(&self.rpc, "eth_getCode", json!([address, tag])),
            )
        });
        fn read<T>(what: &str, result: Result<Option<T>>) -> Result<T, RpcStateError> {
            result
                .map_err(|e| RpcStateError(format!("{e:#}")))?
                .ok_or_else(|| RpcStateError(format!("{what}: no result")))
        }
        let balance = read("eth_getBalance", balance)?;
        let nonce = read("eth_getTransactionCount", nonce)?;
        let code = read("eth_getCode", code)?;
        // An empty account and a missing one execute alike from EIP-161 on.
        if balance.is_zero() && nonce.is_zero() && code.is_empty() {
            return Ok(None);
        }
        let mut info = AccountInfo::empty().with_balance(balance).with_nonce(nonce.to());
        if !code.is_empty() {
            let code = Bytecode::new_raw(code);
            self.codes.insert(code.hash_slow(), code.clone());
            info = info.with_code(code);
        }
        Ok(Some(info))
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, RpcStateError> {
        self.codes.get(code_hash).cloned().ok_or_else(|| RpcStateError(format!("no code for {code_hash}")))
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> Result<U256, RpcStateError> {
        let tag = self.tag();
        self.get("eth_getStorageAt", json!([address, B256::from(*key), tag]))
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, RpcStateError> {
        #[derive(Deserialize)]
        struct Block {
            hash: B256,
        }
        let block: Block = self.get("eth_getBlockByNumber", json!([format!("{number:#x}"), false]))?;
        Ok(block.hash)
    }
}

/// A block's pre-state as a replay read it, kept in a fixture so the replay runs offline: the
/// accounts (balance, nonce, code), slots and block hashes, keyed as the RPC reads them.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct StateFixture {
    #[serde(default)]
    pub accounts: std::collections::BTreeMap<Address, FixtureAccount>,
    #[serde(default)]
    pub storage: std::collections::BTreeMap<Address, std::collections::BTreeMap<B256, U256>>,
    #[serde(default)]
    pub block_hashes: std::collections::BTreeMap<u64, B256>,
}

/// An account in a [`StateFixture`].
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct FixtureAccount {
    pub balance: U256,
    pub nonce: u64,
    #[serde(default)]
    pub code: Bytes,
}

/// What a [`FixtureState`] was asked for and didn't hold (it answered with an empty account, a
/// zero slot or a zero hash): what a fixture still needs from the chain.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct StateMisses {
    pub accounts: std::collections::BTreeSet<Address>,
    pub storage: std::collections::BTreeSet<(Address, B256)>,
    pub block_hashes: std::collections::BTreeSet<u64>,
}

impl StateMisses {
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.storage.is_empty() && self.block_hashes.is_empty()
    }
}

/// A replay's state from a [`StateFixture`], recording its misses: a fixture is complete when a
/// replay misses nothing.
#[derive(Debug)]
pub struct FixtureState {
    fixture: StateFixture,
    codes: HashMap<B256, Bytecode>,
    misses: std::sync::Arc<parking_lot::Mutex<StateMisses>>,
}

impl FixtureState {
    pub fn new(fixture: StateFixture) -> Self {
        Self { fixture, codes: HashMap::new(), misses: Default::default() }
    }

    /// The misses, shared: readable after the EVM that owns the state is gone.
    pub fn misses(&self) -> std::sync::Arc<parking_lot::Mutex<StateMisses>> {
        self.misses.clone()
    }
}

impl Database for FixtureState {
    type Error = RpcStateError;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, RpcStateError> {
        let Some(account) = self.fixture.accounts.get(address) else {
            self.misses.lock().accounts.insert(*address);
            return Ok(None);
        };
        if account.balance.is_zero() && account.nonce == 0 && account.code.is_empty() {
            return Ok(None);
        }
        let mut info = AccountInfo::empty().with_balance(account.balance).with_nonce(account.nonce);
        if !account.code.is_empty() {
            let code = Bytecode::new_raw(account.code.clone());
            self.codes.insert(code.hash_slow(), code.clone());
            info = info.with_code(code);
        }
        Ok(Some(info))
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, RpcStateError> {
        self.codes.get(code_hash).cloned().ok_or_else(|| RpcStateError(format!("no code for {code_hash}")))
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> Result<U256, RpcStateError> {
        let slot = B256::from(*key);
        match self.fixture.storage.get(address).and_then(|s| s.get(&slot)) {
            Some(value) => Ok(*value),
            None => {
                self.misses.lock().storage.insert((*address, slot));
                Ok(U256::ZERO)
            }
        }
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, RpcStateError> {
        let number: u64 = number.saturating_to();
        match self.fixture.block_hashes.get(&number) {
            Some(hash) => Ok(*hash),
            None => {
                self.misses.lock().block_hashes.insert(number);
                Ok(B256::ZERO)
            }
        }
    }
}

/// Calls `method`, retrying with backoff: public archive endpoints rate
/// limit the many reads a block needs.
pub async fn call<T: DeserializeOwned>(rpc: &JsonRpc, method: &str, params: serde_json::Value) -> Result<Option<T>> {
    let mut delay = std::time::Duration::from_millis(250);
    let mut attempt = 0;
    loop {
        match rpc.call(method, params.clone()).await {
            Ok(result) => return Ok(result),
            Err(e) if attempt < 12 => {
                tracing::debug!(method, error = %e, "retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_secs(15));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// What a replay checked, and every difference from the chain.
#[derive(Debug, Default)]
pub struct ReplayReport {
    pub transactions: usize,
    pub accounts: usize,
    pub slots: usize,
    pub mismatches: Vec<String>,
}

/// A receipt as an RPC serves it: what a replay compares.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcReceipt {
    pub transaction_hash: B256,
    pub status: Option<U64>,
    pub cumulative_gas_used: U64,
    pub logs: Vec<RpcLog>,
}

/// A log as an RPC serves it.
#[derive(Clone, Debug, Deserialize)]
pub struct RpcLog {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
}

/// Re-executes `block` with `evm_config` on its parent's state from `rpc`,
/// and compares the outcome with the chain's. Blocks; call it off the
/// runtime that `handle` drives.
pub fn replay_block<E>(
    evm_config: &E,
    rpc: &JsonRpc,
    handle: &Handle,
    block: &RecoveredBlock<BlockTy<E::Primitives>>,
) -> Result<ReplayReport>
where
    E: ConfigureEvm,
{
    let number = block.header().number();
    let parent = number.checked_sub(1).ok_or_else(|| eyre!("the genesis block has no parent"))?;
    let state = RpcState::new(rpc.clone(), handle.clone(), parent);
    let mut executor = evm_config.executor_for_block(state, block.sealed_block()).map_err(|e| eyre!("{e}"))?;
    executor.apply_pre_execution_changes()?;
    for tx in block.transactions_recovered() {
        executor.execute_transaction(tx)?;
    }
    let output = executor.finish()?;
    let expected: Vec<RpcReceipt> = handle
        .block_on(call(rpc, "eth_getBlockReceipts", json!([format!("{number:#x}")])))?
        .ok_or_else(|| eyre!("no receipts for block {number}"))?;
    let mut report = compare_outcome(rpc, handle, block.header(), &output, &expected)?;
    report.transactions = block.transaction_count();
    Ok(report)
}

/// Compares a block's execution outcome with the chain's: its gas, receipts root and logs bloom,
/// each receipt against `expected` (the chain's, as its RPC serves them), and every account the
/// block changed against the RPC's state after it.
pub fn compare_outcome<R: Receipt>(
    rpc: &JsonRpc,
    handle: &Handle,
    header: &impl BlockHeader,
    output: &reth_evm::BlockExecutionOutput<R>,
    expected: &[RpcReceipt],
) -> Result<ReplayReport> {
    let number = header.number();
    let mut report = ReplayReport::default();
    let mismatch = |report: &mut ReplayReport, what: String| report.mismatches.push(what);

    // The block's commitments.
    if output.result.gas_used != header.gas_used() {
        mismatch(&mut report, format!("gas used {} (header {})", output.result.gas_used, header.gas_used()));
    }
    let receipts = &output.result.receipts;
    let with_bloom: Vec<_> = receipts.iter().map(TxReceipt::with_bloom_ref).collect();
    let receipts_root = calculate_receipt_root(&with_bloom);
    if receipts_root != header.receipts_root() {
        mismatch(&mut report, format!("receipts root {receipts_root} (header {})", header.receipts_root()));
    }
    let bloom = with_bloom.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.bloom_ref());
    if bloom != header.logs_bloom() {
        mismatch(&mut report, "logs bloom".to_owned());
    }

    // Each receipt, against the chain's.
    if expected.len() != receipts.len() {
        mismatch(&mut report, format!("{} receipts (chain {})", receipts.len(), expected.len()));
    }
    for (index, (ours, chain)) in receipts.iter().zip(expected).enumerate() {
        compare_receipt(&mut report, index, ours, chain);
    }

    // Every account the block changed, against the chain's state after it.
    let at = format!("{number:#x}");
    for (address, account) in &output.state.state {
        report.accounts += 1;
        let (balance, nonce) = account.info.as_ref().map_or((U256::ZERO, 0), |info| (info.balance, info.nonce));
        let chain_balance: U256 =
            handle.block_on(call(rpc, "eth_getBalance", json!([address, at])))?.unwrap_or_default();
        let chain_nonce: U64 =
            handle.block_on(call(rpc, "eth_getTransactionCount", json!([address, at])))?.unwrap_or_default();
        if balance != chain_balance {
            mismatch(&mut report, format!("{address}: balance {balance} (chain {chain_balance})"));
        }
        if nonce != chain_nonce.to::<u64>() {
            mismatch(&mut report, format!("{address}: nonce {nonce} (chain {chain_nonce})"));
        }
        let code_hash = account.info.as_ref().map_or(KECCAK256_EMPTY, |info| info.code_hash);
        let chain_code: Bytes = handle.block_on(call(rpc, "eth_getCode", json!([address, at])))?.unwrap_or_default();
        if code_hash != keccak256(&chain_code) {
            mismatch(&mut report, format!("{address}: code hash {code_hash} (chain {})", keccak256(&chain_code)));
        }
        for (slot, value) in &account.storage {
            report.slots += 1;
            let ours = value.present_value();
            let chain: U256 = handle
                .block_on(call(rpc, "eth_getStorageAt", json!([address, B256::from(*slot), at])))?
                .unwrap_or_default();
            if ours != chain {
                mismatch(&mut report, format!("{address}[{slot:#x}]: {ours} (chain {chain})"));
            }
        }
    }
    Ok(report)
}

fn compare_receipt<R: Receipt>(report: &mut ReplayReport, index: usize, ours: &R, chain: &RpcReceipt) {
    let mut differ = |what: String| report.mismatches.push(format!("tx {index}: {what}"));
    if let Some(status) = chain.status
        && ours.status() != !status.is_zero()
    {
        differ(format!("status {} (chain {status})", ours.status()));
    }
    if ours.cumulative_gas_used() != chain.cumulative_gas_used.to::<u64>() {
        differ(format!("cumulative gas {} (chain {})", ours.cumulative_gas_used(), chain.cumulative_gas_used));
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

/// Fetches a block with its transactions from `rpc` as an Ethereum block,
/// with its senders recovered.
pub async fn fetch_block(rpc: &JsonRpc, number: u64) -> Result<RecoveredBlock<reth_ethereum_primitives::Block>> {
    use reth_primitives_traits::SealedBlock;
    let block: alloy_rpc_types_eth::Block = call(rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), true]))
        .await?
        .ok_or_else(|| eyre!("no block {number}"))?;
    let hash = block.header.hash;
    let block: reth_ethereum_primitives::Block = block.into_consensus().convert_transactions();
    let sealed = SealedBlock::seal_slow(block);
    if sealed.hash() != hash {
        return Err(eyre!("block {number} hashes to {} locally, {hash} on the RPC", sealed.hash()));
    }
    sealed.try_recover().map_err(|e| eyre!("recovering senders of block {number}: {e}"))
}
