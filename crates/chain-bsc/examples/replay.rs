//! Re-executes real BSC blocks with megarpc's executor on their parents' state read from an
//! archive RPC, and compares each outcome with the chain's: the block's gas, receipts root and logs
//! bloom, every receipt, and the balance, nonce, code and storage of every account it changed.
//! Parlia's snapshot (validators and recent signers) is built from the RPC's headers, from the
//! latest validator-set switch far enough back, and so are the finality reward's weights.
//!
//!   cargo run --release -p megarpc-chain-bsc --example replay -- <archive-rpc> <block>...
//!
//! `BSC_CHAIN_ID=97` replays Chapel.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use alloy_consensus::transaction::{Recovered, SignerRecoverable};
use alloy_consensus::{EthereumTxEnvelope, Header, TxEip4844};
use alloy_primitives::{Address, B256, U256};
use eyre::{Result, WrapErr, eyre};
use megarpc_chain_bsc::chainspec::{BscChain, BscFork};
use megarpc_chain_bsc::evm::BscSpec;
use megarpc_chain_bsc::executor::{BscBlockExecutorFactory, BscExecutionCtx, evm_env};
use megarpc_chain_bsc::parlia::{
    DEFAULT_EPOCH_LENGTH, FF_REWARD_DISTRIBUTION_INTERVAL, HeaderSource, LORENTZ_EPOCH_LENGTH, MAXWELL_EPOCH_LENGTH,
    Parlia, Snapshot, SnapshotBuilder,
};
use megarpc_node_core::replay::{RpcReceipt, RpcState, call, compare_outcome};
use megarpc_node_core::rpc::JsonRpc;
use reth_ethereum_primitives::TransactionSigned;
use reth_evm::{BlockExecutor, BlockExecutorFactory};
use serde_json::{Value, json};
use tokio::runtime::Handle;

/// Headers from the RPC, by number and hash, fetched in batches.
struct RpcHeaders {
    rpc: JsonRpc,
    handle: Handle,
    by_hash: HashMap<B256, Header>,
    by_number: BTreeMap<u64, B256>,
}

impl RpcHeaders {
    fn decode(value: Value) -> Result<(B256, Header)> {
        let header: alloy_rpc_types_eth::Header = serde_json::from_value(value)?;
        let hash = header.hash;
        let inner = header.inner;
        if inner.hash_slow() != hash {
            return Err(eyre!("block {} hashes to {} locally, {hash} on the RPC", inner.number, inner.hash_slow()));
        }
        Ok((hash, inner))
    }

    /// Fetches headers `from..=to` (that aren't held yet).
    fn fetch(&mut self, from: u64, to: u64) -> Result<()> {
        let missing: Vec<u64> = (from..=to).filter(|n| !self.by_number.contains_key(n)).collect();
        for chunk in missing.chunks(20) {
            let calls: Vec<(&str, Value)> =
                chunk.iter().map(|n| ("eth_getBlockByNumber", json!([format!("{n:#x}"), false]))).collect();
            // (public archive endpoints rate limit: back off and retry the batch)
            let mut delay = std::time::Duration::from_millis(500);
            let answers = loop {
                let attempt = self.handle.block_on(self.rpc.batch(&calls)).and_then(|answers| {
                    answers.into_iter().collect::<Result<Vec<Value>>>().map_err(|e| eyre!("{e}"))
                });
                match attempt {
                    Ok(answers) => break answers,
                    Err(e) if delay < std::time::Duration::from_secs(60) => {
                        tracing::debug!(error = %e, "retrying a header batch");
                        std::thread::sleep(delay);
                        delay *= 2;
                    }
                    Err(e) => return Err(e),
                }
            };
            for (n, value) in chunk.iter().zip(answers) {
                let (hash, header) = Self::decode(value).wrap_err_with(|| format!("header {n}"))?;
                self.by_number.insert(*n, hash);
                self.by_hash.insert(hash, header);
            }
        }
        Ok(())
    }

    fn number(&mut self, n: u64) -> Result<Header> {
        self.fetch(n, n)?;
        Ok(self.by_hash[&self.by_number[&n]].clone())
    }
}

impl HeaderSource for RpcHeaders {
    fn header_by_hash(&mut self, hash: B256) -> Option<Header> {
        self.by_hash.get(&hash).cloned()
    }
}

/// The epoch length in force at a block well past its forks' transitions.
fn epoch_length(chain: &BscChain, header: &Header) -> u64 {
    if chain.is_active(BscFork::Maxwell, header.number, header.timestamp) {
        MAXWELL_EPOCH_LENGTH
    } else if chain.is_active(BscFork::Lorentz, header.number, header.timestamp) {
        LORENTZ_EPOCH_LENGTH
    } else {
        DEFAULT_EPOCH_LENGTH
    }
}

/// The snapshot builder, started at the latest validator-set switch at least `margin` blocks
/// before `number`: at the switch the epoch header's validators (and turn length) take over.
fn snapshots(parlia: &Parlia, headers: &mut RpcHeaders, number: u64, margin: u64) -> Result<SnapshotBuilder> {
    let probe = headers.number(number - 1)?;
    let epoch = epoch_length(&parlia.chain, &probe);
    let mut boundary = (number.saturating_sub(margin) / epoch) * epoch;
    loop {
        let checkpoint = headers.number(boundary)?;
        let validators =
            parlia.validators(&checkpoint, epoch).ok_or_else(|| eyre!("epoch block {boundary} has no validators"))?;
        let turn_length = parlia.turn_length(&checkpoint, epoch).unwrap_or(1);
        let check_len = (validators.consensus.len() as u64 / 2 + 1) * u64::from(turn_length) - 1;
        if boundary == 0 {
            // From genesis: its validators from block 0.
            headers.fetch(0, number - 1)?;
            let snap = Snapshot::new(validators.consensus, 0, checkpoint.hash_slow(), epoch, validators.vote);
            return Ok(SnapshotBuilder::from(snap));
        }
        let switch = boundary + check_len;
        if switch + margin > number && boundary >= epoch {
            boundary -= epoch;
            continue;
        }
        headers.fetch(switch, number - 1)?;
        let switch_header = headers.number(switch)?;
        let mut snap = Snapshot::new(validators.consensus, switch, switch_header.hash_slow(), epoch, validators.vote);
        snap.turn_length = Some(turn_length);
        if parlia.chain.is_active(BscFork::Bohr, switch, switch_header.timestamp) {
            snap.recent_proposers = BTreeMap::from([(u64::MAX - switch / epoch, Address::ZERO)]);
        }
        return Ok(SnapshotBuilder::from(snap));
    }
}

/// From Plato, every 200th block: the validators' vote weights over the last 200 headers'
/// attestations (`distribute_finality_reward`).
fn finality_weights(
    parlia: &Parlia,
    builder: &mut SnapshotBuilder,
    headers: &mut RpcHeaders,
    number: u64,
    parent: B256,
) -> Result<(Vec<Address>, Vec<U256>)> {
    let mut weights: HashMap<Address, U256> = HashMap::new();
    let start = number.saturating_sub(FF_REWARD_DISTRIBUTION_INTERVAL).max(1);
    let mut target = parent;
    for _ in start..number {
        let header = headers.header_by_hash(target).ok_or_else(|| eyre!("no header {target}"))?;
        let snap = builder.snapshot(parlia, headers, header.parent_hash).ok_or_else(|| eyre!("no snapshot before {}", header.number))?;
        if let Some(att) = parlia.attestation(&header, snap.epoch_num) {
            let justified = headers.header_by_hash(att.data.target_hash).ok_or_else(|| eyre!("no justified header"))?;
            let before = builder
                .snapshot(parlia, headers, justified.parent_hash)
                .ok_or_else(|| eyre!("no snapshot before justified {}", justified.number))?;
            let votes = (0..64).filter(|i| att.vote_address_set & (1 << i) != 0).count();
            if votes > before.validators.len() {
                return Err(eyre!("block {}: {votes} votes from {} validators", header.number, before.validators.len()));
            }
            let mut valid = 0usize;
            for (i, v) in before.validators.iter().enumerate() {
                if att.vote_address_set & (1 << i) != 0 {
                    *weights.entry(*v).or_default() += U256::from(1);
                    valid += 1;
                }
            }
            let quorum = (before.validators.len() * 2).div_ceil(3);
            if valid > quorum {
                *weights.entry(header.beneficiary).or_default() += U256::from(valid - quorum);
            }
        }
        target = header.parent_hash;
    }
    let mut validators: Vec<Address> = weights.keys().copied().collect();
    validators.sort();
    let weights = validators.iter().map(|v| weights[v]).collect();
    Ok((validators, weights))
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();
    let mut args = std::env::args().skip(1);
    let usage = || eyre!("usage: replay <archive-rpc> <block>...");
    let rpc = JsonRpc::new([args.next().ok_or_else(usage)?]);
    let blocks = args.map(|b| b.parse::<u64>()).collect::<Result<Vec<_>, _>>()?;
    let chain_id = std::env::var("BSC_CHAIN_ID").ok().and_then(|c| c.parse().ok()).unwrap_or(56);
    let chain = Arc::new(BscChain::for_chain(chain_id).ok_or_else(|| eyre!("chain {chain_id} isn't BSC's"))?);
    let parlia = Parlia::new((*chain).clone());
    let runtime = tokio::runtime::Runtime::new()?;
    let handle = runtime.handle().clone();
    let factory = BscBlockExecutorFactory::new(chain.clone());

    let mut clean = true;
    for number in blocks {
        let mut headers =
            RpcHeaders { rpc: rpc.clone(), handle: handle.clone(), by_hash: HashMap::new(), by_number: BTreeMap::new() };
        let raw: Value = runtime
            .block_on(call(&rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), true])))?
            .ok_or_else(|| eyre!("no block {number}"))?;
        let mut txs = Vec::new();
        for tx in raw["transactions"].as_array().cloned().unwrap_or_default() {
            let tx: alloy_rpc_types_eth::Transaction<EthereumTxEnvelope<TxEip4844>> =
                serde_json::from_value(tx).wrap_err("decoding a transaction")?;
            let tx: TransactionSigned = tx.inner.into_inner();
            let signer = tx.recover_signer().map_err(|e| eyre!("recovering a sender of block {number}: {e}"))?;
            txs.push(Recovered::new_unchecked(tx, signer));
        }
        let (_, header) = RpcHeaders::decode(raw)?;
        let parent = headers.number(number - 1)?;

        let reward_block = chain.is_active(BscFork::Plato, number, header.timestamp)
            && number.is_multiple_of(FF_REWARD_DISTRIBUTION_INTERVAL);
        let margin = if reward_block { 2 * FF_REWARD_DISTRIBUTION_INTERVAL + 64 } else { 64 };
        let mut builder = snapshots(&parlia, &mut headers, number, margin)?;
        let snapshot = builder
            .snapshot(&parlia, &mut headers, header.parent_hash)
            .ok_or_else(|| eyre!("no snapshot after block {}", number - 1))?;
        let finality_reward = if reward_block {
            Some(finality_weights(&parlia, &mut builder, &mut headers, number, header.parent_hash)?)
        } else {
            None
        };

        let state = RpcState::new(rpc.clone(), handle.clone(), number - 1);
        let evm = factory.evm_with_database(state, evm_env(&chain, &header));
        let ctx = BscExecutionCtx {
            header: header.clone(),
            parent,
            snapshot,
            finality_reward,
            tx_count_hint: Some(txs.len()),
        };
        let mut executor = factory.create_executor(evm, ctx);
        executor.apply_pre_execution_changes()?;
        for tx in &txs {
            executor.execute_transaction(tx.as_recovered_ref())?;
        }
        let output = executor.finish()?;

        let expected: Vec<RpcReceipt> = match runtime
            .block_on(call::<Vec<RpcReceipt>>(&rpc, "eth_getBlockReceipts", json!([format!("{number:#x}")])))
        {
            Ok(Some(all)) => all,
            _ => txs
                .iter()
                .map(|tx| {
                    runtime
                        .block_on(call(&rpc, "eth_getTransactionReceipt", json!([tx.tx_hash()])))?
                        .ok_or_else(|| eyre!("no receipt for {}", tx.tx_hash()))
                })
                .collect::<Result<_>>()?,
        };
        let report = compare_outcome(&rpc, &handle, &header, &output, &expected)?;
        let verdict = if report.mismatches.is_empty() { "matches" } else { "DIFFERS" };
        println!(
            "block {number} ({:?}): {verdict} ({} txs, {} accounts, {} slots checked)",
            BscSpec::at(&chain, number, header.timestamp).0,
            txs.len(),
            report.accounts,
            report.slots,
        );
        for m in &report.mismatches {
            println!("  {m}");
        }
        clean &= report.mismatches.is_empty();
    }
    if !clean {
        return Err(eyre!("blocks differ from the chain"));
    }
    Ok(())
}
