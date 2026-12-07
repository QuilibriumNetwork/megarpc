//! Real Mantle blocks re-executed offline on their recorded parent state, compared with the
//! chain's outcome: the block's gas, receipts root and logs bloom, every receipt, and every changed
//! account's balance, nonce, code and storage (`examples/replay.rs`'s checks, without the RPC).
//!
//! Each fixture (`tests/fixtures/replay/*.json.zst`) holds the block as the RPC serves it, its
//! receipts, the pre-state the replay reads (node-core's `StateFixture`) and the post-state of what
//! it changes. A fixture is grown by `scripts/replay_fixture.py`-style tooling: run with
//! `MANTLE_REPLAY_MISSES=<dir>`, and what the replay read but the fixture lacked (and the changed
//! accounts and slots it has no post-state for) is written there to be fetched from an archive RPC;
//! a complete fixture misses nothing.

use std::collections::BTreeMap;

use alloy_consensus::{BlockHeader, TxReceipt, proofs::calculate_receipt_root};
use alloy_op_evm::{OpBlockExecutionCtx, OpReceiptBuilder, PostExecMode, evm_env_for_op_block};
use alloy_op_hardforks::OpHardforks;
use alloy_primitives::{Address, B256, Bloom, Bytes, I256, KECCAK256_EMPTY, U64, U256};
use megarpc_chain_mantle::executor::MantleBlockExecutorFactory;
use megarpc_chain_mantle::tx::MantleTxEnvelope;
use megarpc_node_core::replay::{FixtureState, StateFixture};
use op_alloy::consensus::OpReceiptEnvelope;
use reth_evm::{BlockExecutor, BlockExecutorFactory};
use reth_primitives_traits::RecoveredBlock;
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    chain: u64,
    block: alloy_rpc_types_eth::Block<op_alloy_rpc_types::Transaction<MantleTxEnvelope>>,
    receipts: Vec<RpcReceipt>,
    #[serde(default)]
    pre: StateFixture,
    #[serde(default)]
    post: Post,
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
    deposit_nonce: Option<U64>,
}

#[derive(Deserialize)]
struct RpcLog {
    address: Address,
    topics: Vec<B256>,
    data: Bytes,
}

/// Replays one fixture: its mismatches, and what it's missing.
fn replay(name: &str, fixture: Fixture) -> (Vec<String>, serde_json::Value) {
    let Fixture { chain, block, receipts: expected, pre, post } = fixture;
    let number = block.header.number;
    let hash = block.header.hash;
    let header = block.header.inner;
    assert_eq!(header.hash_slow(), hash, "{name}: the header hashes to its hash");
    let alloy_rpc_types_eth::BlockTransactions::Full(txs) = block.transactions else { panic!("{name}: no transactions") };
    let txs: Vec<_> = txs.into_iter().map(|tx| tx.inner.inner).collect();

    let factory = MantleBlockExecutorFactory::for_chain(chain);
    let pre_balances: BTreeMap<Address, U256> = pre.accounts.iter().map(|(a, acc)| (*a, acc.balance)).collect();
    let state = FixtureState::new(pre);
    let misses = state.misses();
    let env = evm_env_for_op_block(&header, factory.op().spec(), chain);
    let evm = factory.evm_with_database(state, env);
    let ctx = OpBlockExecutionCtx {
        parent_hash: header.parent_hash,
        no_user_tx_activation_block: false,
        parent_beacon_block_root: header.parent_beacon_block_root,
        extra_data: header.extra_data.clone(),
        post_exec_mode: PostExecMode::Disabled,
    };
    let mut executor = factory.create_executor(evm, ctx);
    executor.apply_pre_execution_changes().unwrap();
    let incomplete = |misses: &megarpc_node_core::replay::StateMisses| {
        serde_json::json!({
            "chain": chain,
            "block": number,
            "pre": misses,
            "post": { "accounts": [], "storage": [] },
        })
    };
    for tx in &txs {
        if let Err(e) = executor.execute_transaction(tx.as_recovered_ref()) {
            // a missing account (read as empty) can make a transaction invalid: fetch, then retry
            let missed = misses.lock().clone();
            assert!(!missed.is_empty(), "{name}: {e}");
            return (Vec::new(), incomplete(&missed));
        }
    }
    let output = executor.finish().unwrap();

    let mut mismatches = Vec::new();
    let mut mismatch = |what: String| mismatches.push(format!("{name}: {what}"));
    if output.result.gas_used != header.gas_used() {
        mismatch(format!("gas used {} (header {})", output.result.gas_used, header.gas_used()));
    }
    let receipts: &[OpReceiptEnvelope] = &output.result.receipts;
    // Mantle never runs Canyon: deposit nonces stay out of the receipts root
    let spec = factory.op().spec();
    let receipts_root = if spec.is_regolith_active_at_timestamp(header.timestamp())
        && !spec.is_canyon_active_at_timestamp(header.timestamp())
    {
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
    if receipts.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.bloom()) != header.logs_bloom() {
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
        if let OpReceiptEnvelope::Deposit(deposit) = ours
            && deposit.receipt.deposit_nonce != chain.deposit_nonce.map(|n| n.to::<u64>())
        {
            mismatch(format!("tx {index}: deposit nonce {:?} (chain {:?})", deposit.receipt.deposit_nonce, chain.deposit_nonce));
        }
        let logs = ours.logs();
        if logs.len() != chain.logs.len()
            || logs.iter().zip(&chain.logs).any(|(o, c)| o.address != c.address || o.topics() != c.topics.as_slice() || o.data.data != c.data)
        {
            mismatch(format!("tx {index}: logs differ"));
        }
    }

    // the indexer's attribution of meta transactions' sponsors (their only part in these blocks):
    // each sponsor's balance moves by what it's charged
    let consensus_block = alloy_consensus::Block {
        header: header.clone(),
        body: alloy_consensus::BlockBody {
            transactions: txs.iter().map(|tx| tx.inner().clone()).collect(),
            ommers: Vec::new(),
            withdrawals: None,
        },
    };
    let recovered = RecoveredBlock::new_unhashed(consensus_block, txs.iter().map(|tx| tx.signer()).collect());
    let mut sponsors: BTreeMap<Address, I256> = BTreeMap::new();
    for entry in megarpc_chain_mantle::family::meta_tx_fees(chain, &recovered, receipts) {
        if let [_, sponsor] = entry.as_slice() {
            *sponsors.entry(sponsor.address).or_default() += sponsor.delta;
        }
    }
    for (sponsor, delta) in &sponsors {
        if let (Some(before), Some(after)) = (pre_balances.get(sponsor), post.accounts.get(sponsor)) {
            let moved = I256::from_raw(after.balance).wrapping_sub(I256::from_raw(*before));
            if moved != *delta {
                mismatch(format!("sponsor {sponsor}: attributed {delta}, its balance moved {moved}"));
            }
        }
    }

    // the changed accounts and slots, against the chain's state after the block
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
                    mismatch(format!(
                        "{address}: balance {balance}, nonce {nonce}, code {code_hash} (chain {}, {}, {chain_code})",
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
    let missing = serde_json::json!({
        "chain": chain,
        "block": number,
        "pre": misses,
        "post": { "accounts": post_accounts, "storage": post_slots },
    });
    let complete = misses.is_empty() && post_accounts.is_empty() && post_slots.is_empty();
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
            if let Ok(out) = std::env::var("MANTLE_REPLAY_MISSES") {
                let file = format!("{out}/{}.misses.json", name.trim_end_matches(".json.zst"));
                std::fs::write(file, serde_json::to_vec_pretty(&missing).unwrap()).unwrap();
            }
            incomplete.push(name.clone());
        }
    }
    assert!(incomplete.is_empty(), "incomplete fixtures (run with MANTLE_REPLAY_MISSES to list what they need): {incomplete:?}");
    assert!(mismatches.is_empty(), "replays differ from the chain:\n{}", mismatches.join("\n"));
}
