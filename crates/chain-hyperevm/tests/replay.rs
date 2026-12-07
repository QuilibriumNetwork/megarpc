//! Real HyperEVM blocks re-executed offline on their recorded parent state by
//! [`HyperBlockExecutorFactory`] and compared with the chain: gas, receipts root, logs bloom, every
//! receipt, and every changed account's balance, nonce, code and storage (system transactions'
//! effects included).
//!
//! The fixtures (`tests/fixtures/replay/*.json.zst`) hold a block as the RPC serves it (user
//! transactions only), its receipts, its system transactions (`eth_getSystemTxsByBlockNumber`,
//! which names their senders), the pre-state the replay reads and the post-state of what it
//! changes; they're grown from the RPC as chain-mantle's are (`HYPEREVM_REPLAY_MISSES=<dir>` writes
//! what a fixture still lacks; its state comes from an archive endpoint, since the public RPC
//! answers state queries with today's state). Read-precompile answers, which a block's record holds
//! and no RPC serves, are taken from the archive endpoint's call traces of the user transactions
//! (each call's input, the callee frame's gas, its output and gas used: a record's pair); the
//! replay finds each by input and gas, so a wrong key fails the block.

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_consensus::{BlockHeader, TxLegacy, TxReceipt, proofs::calculate_receipt_root};
use alloy_primitives::{Address, B256, Bloom, Bytes, KECCAK256_EMPTY, TxKind, U64, U256};
use megarpc_chain_hyperevm::executor::{
    HyperBlockExecutorFactory, HyperBlockInput, HyperExecutionCtx, SystemTx,
};
use megarpc_chain_hyperevm::precompiles::ReadPrecompiles;
use megarpc_chain_hyperevm::record::{CallResult, ReadCalls};
use megarpc_chain_hyperevm::spec::Network;
use megarpc_node_core::replay::{FixtureState, StateFixture};
use reth_evm::{BlockExecutor, BlockExecutorFactory, ConfigureEvm};
use reth_evm_ethereum::EthEvmConfig;
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    chain: u64,
    block: alloy_rpc_types_eth::Block<alloy_rpc_types_eth::Transaction>,
    receipts: Vec<RpcReceipt>,
    #[serde(default)]
    system_txs: Vec<RpcSystemTx>,
    #[serde(default)]
    read_precompile_calls: Vec<ReadCall>,
    #[serde(default)]
    pre: StateFixture,
    #[serde(default)]
    post: Post,
}

/// A system transaction as `eth_getSystemTxsByBlockNumber` serves it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcSystemTx {
    chain_id: U64,
    nonce: U64,
    gas: U64,
    to: Address,
    value: U256,
    input: Bytes,
    from: Address,
}

/// A read-precompile call as the archive's call trace shows it: what a record's
/// `read_precompile_calls` pair holds.
#[derive(Deserialize)]
struct ReadCall {
    address: Address,
    input: Bytes,
    gas: U64,
    gas_used: U64,
    output: Bytes,
    error: Option<String>,
}

/// The block's answers, grouped by address in call order.
fn read_answers(calls: Vec<ReadCall>) -> ReadCalls {
    let mut answers = ReadCalls::new();
    for c in calls {
        let result = match c.error.as_deref() {
            None => CallResult::Ok { gas_used: c.gas_used.to(), output: c.output },
            Some(e) if e.contains("out of gas") => CallResult::OutOfGas,
            Some(_) => CallResult::Error,
        };
        answers.entry(c.address).or_default().push(((c.input, c.gas.to()), result));
    }
    answers
}

impl RpcSystemTx {
    fn into_system_tx(self) -> SystemTx {
        SystemTx {
            sender: self.from,
            tx: TxLegacy {
                chain_id: Some(self.chain_id.to()),
                nonce: self.nonce.to(),
                gas_price: 0,
                gas_limit: self.gas.to(),
                to: TxKind::Call(self.to),
                value: self.value,
                input: self.input,
            },
        }
    }
}

#[derive(Default, Deserialize)]
struct Post {
    #[serde(default)]
    accounts: BTreeMap<Address, PostAccount>,
    #[serde(default)]
    storage: BTreeMap<Address, BTreeMap<B256, U256>>,
}

#[derive(Deserialize)]
struct PostAccount {
    balance: U256,
    nonce: u64,
    #[serde(default)]
    code: Bytes,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcReceipt {
    status: Option<U64>,
    cumulative_gas_used: U64,
    logs: Vec<RpcLog>,
}

#[derive(Deserialize)]
struct RpcLog {
    address: Address,
    topics: Vec<B256>,
    data: Bytes,
}

fn replay(name: &str, fixture: Fixture) -> (Vec<String>, serde_json::Value) {
    let Fixture { chain, block, receipts: expected, system_txs, read_precompile_calls, pre, post } = fixture;
    let number = block.header.number;
    let hash = block.header.hash;
    let pre_accounts: BTreeMap<Address, U256> = pre.accounts.iter().map(|(a, acc)| (*a, acc.balance)).collect();
    let header = block.header.inner.clone();
    let mut mismatches = Vec::new();
    if header.hash_slow() != hash {
        mismatches.push(format!("{name}: the header hashes to {}, not the RPC's {hash}", header.hash_slow()));
    }
    let alloy_rpc_types_eth::BlockTransactions::Full(txs) = block.transactions else { panic!("{name}: no transactions") };
    let txs: Vec<_> = txs
        .into_iter()
        .map(|tx| {
            let signer = tx.inner.signer();
            let signed: reth_ethereum_primitives::TransactionSigned = tx.inner.into_inner().into();
            alloy_consensus::transaction::Recovered::new_unchecked(signed, signer)
        })
        .collect();

    let network = if chain == megarpc_chain_hyperevm::HYPEREVM_MAINNET { Network::MAINNET } else { Network::TESTNET };
    let factory = HyperBlockExecutorFactory::new(network);
    let input = HyperBlockInput {
        system_txs: system_txs.into_iter().map(RpcSystemTx::into_system_tx).collect(),
        reads: Arc::new(ReadPrecompiles::new(number, read_answers(read_precompile_calls), None)),
        recorded: None,
    };
    let state = FixtureState::new(pre);
    let misses = state.misses();
    let env = EthEvmConfig::new(factory.chain_spec().clone()).evm_env(&header).unwrap();
    let evm = factory.evm_with_database(state, env);
    let ctx = HyperExecutionCtx { hash, parent_hash: header.parent_hash, number, input: Arc::new(input) };
    let mut executor = factory.create_executor(evm, ctx);
    let executed = executor
        .apply_pre_execution_changes()
        .and_then(|()| txs.iter().try_for_each(|tx| executor.execute_transaction(tx.as_recovered_ref()).map(|_| ())));
    if let Err(e) = executed {
        let missed = misses.lock().clone();
        if missed.is_empty() {
            return (vec![format!("{name}: {e}")], serde_json::Value::Null);
        }
        let missing = serde_json::json!({ "chain": chain, "block": number, "pre": missed, "post": { "accounts": [], "storage": [] } });
        return (Vec::new(), missing);
    }
    let output = executor.finish().unwrap_or_else(|e| panic!("{name}: {e}"));

    let mut mismatch = |what: String| mismatches.push(format!("{name}: {what}"));
    if output.result.gas_used != header.gas_used() {
        mismatch(format!("gas used {} (header {})", output.result.gas_used, header.gas_used()));
    }
    let receipts = &output.result.receipts;
    let with_bloom: Vec<_> = receipts.iter().map(|r| r.clone().into_with_bloom()).collect();
    let root = calculate_receipt_root(&with_bloom);
    if root != header.receipts_root() {
        mismatch(format!("receipts root {root} (header {})", header.receipts_root()));
    }
    if with_bloom.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.bloom()) != header.logs_bloom() {
        mismatch("logs bloom".to_owned());
    }
    if receipts.len() != expected.len() {
        mismatch(format!("{} receipts (chain {})", receipts.len(), expected.len()));
    }
    for (index, (ours, chain)) in receipts.iter().zip(&expected).enumerate() {
        if let Some(status) = chain.status
            && ours.status() != !status.is_zero()
        {
            mismatch(format!("tx {index}: status {} (chain {status})", ours.status()));
        }
        if ours.cumulative_gas_used() != chain.cumulative_gas_used.to::<u64>() {
            mismatch(format!("tx {index}: cumulative gas {} (chain {})", ours.cumulative_gas_used(), chain.cumulative_gas_used));
        }
        let logs = ours.logs();
        if logs.len() != chain.logs.len()
            || logs.iter().zip(&chain.logs).any(|(o, c)| o.address != c.address || o.topics() != c.topics.as_slice() || o.data.data != c.data)
        {
            mismatch(format!("tx {index}: logs differ"));
        }
    }

    let mut post_accounts = Vec::new();
    let mut post_slots = Vec::new();
    for (address, account) in &output.state.state {
        let (balance, nonce, code_hash) = account
            .info
            .as_ref()
            .map_or((U256::ZERO, 0, KECCAK256_EMPTY), |info| (info.balance, info.nonce, info.code_hash));
        match post.accounts.get(address) {
            Some(chain) => {
                let chain_code = alloy_primitives::keccak256(&chain.code);
                if (balance, nonce, code_hash) != (chain.balance, chain.nonce, chain_code) {
                    let before = pre_accounts.get(address).copied().unwrap_or_default();
                    mismatch(format!(
                        "{address}: balance {balance}, nonce {nonce}, code {code_hash} (chain {}, {}, {chain_code}; before {before})",
                        chain.balance, chain.nonce
                    ));
                }
            }
            None => post_accounts.push(*address),
        }
        for (slot, value) in &account.storage {
            let key = B256::from(*slot);
            match post.storage.get(address).and_then(|s| s.get(&key)) {
                Some(chain) => {
                    if value.present_value() != *chain {
                        mismatch(format!("{address}[{key}]: {} (chain {chain})", value.present_value()));
                    }
                }
                None => post_slots.push((*address, key)),
            }
        }
    }
    let misses = misses.lock().clone();
    let complete = misses.is_empty() && post_accounts.is_empty() && post_slots.is_empty();
    let missing = serde_json::json!({
        "chain": chain, "block": number, "pre": misses,
        "post": { "accounts": post_accounts, "storage": post_slots },
    });
    (if complete { mismatches } else { Vec::new() }, if complete { serde_json::Value::Null } else { missing })
}

#[test]
fn replays_match_the_chain() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/replay");
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    names.retain(|n| n.ends_with(".json.zst"));
    names.sort();
    let mut mismatches = Vec::new();
    let mut incomplete = Vec::new();
    for name in &names {
        let bytes = zstd::decode_all(std::fs::File::open(format!("{dir}/{name}")).unwrap()).unwrap();
        let fixture: Fixture = serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (found, missing) = replay(name, fixture);
        mismatches.extend(found);
        if !missing.is_null() {
            if let Ok(out) = std::env::var("HYPEREVM_REPLAY_MISSES") {
                let file = format!("{out}/{}.misses.json", name.trim_end_matches(".json.zst"));
                std::fs::write(file, serde_json::to_vec_pretty(&missing).unwrap()).unwrap();
            }
            incomplete.push(name.clone());
        }
    }
    assert!(incomplete.is_empty(), "incomplete fixtures (run with HYPEREVM_REPLAY_MISSES to list what they need): {incomplete:?}");
    assert!(mismatches.is_empty(), "replays differ from the chain:\n{}", mismatches.join("\n"));
}
