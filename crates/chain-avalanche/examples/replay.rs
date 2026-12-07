//! Re-executes real C-Chain mainnet blocks with megarpc's executor on their parents' state read
//! from an archive RPC, and compares each outcome with the chain's: the block's ext data against
//! its header, every receipt, the balance, nonce, code and storage of every account the block
//! changed, and before Helicon the block's gas, receipts root and logs bloom. From Helicon a
//! header commits to the blocks it settles instead, so the replay rebuilds the parent's gas clock
//! from the header that settles it, executes at that base fee, and checks the block's own gas
//! time against the header that settles it.
//!
//!   cargo run --release -p megarpc-chain-avalanche --example replay -- <archive-rpc> <block>...
//!
//! The RPC must serve historical state (https://api.avax.network/ext/bc/C/rpc and
//! https://avalanche.drpc.org do); without `eth_getBlockReceipts`, receipts are fetched one by one.

use std::collections::HashMap;
use std::sync::Arc;

use alloy_consensus::proofs::{calculate_receipt_root, calculate_transaction_root};
use alloy_consensus::transaction::{Recovered, SignerRecoverable};
use alloy_consensus::{EthereumTxEnvelope, TxEip4844, TxReceipt};
use alloy_primitives::{B256, Bloom, Bytes, keccak256};
use eyre::{Result, WrapErr, eyre};
use megarpc_chain_avalanche::chainspec::{self, AvalancheChain, Fork};
use megarpc_chain_avalanche::clocks::Executed;
use megarpc_chain_avalanche::executor::{AvalancheBlockExecutorFactory, AvalancheExecutionCtx, evm_env};
use megarpc_chain_avalanche::gastime::{self, GasTime};
use megarpc_chain_avalanche::header::AvalancheHeader;
use megarpc_node_core::replay::{RpcReceipt, RpcState, call, compare_outcome};
use megarpc_node_core::rpc::JsonRpc;
use reth_ethereum_primitives::TransactionSigned;
use reth_evm::{BlockExecutor, BlockExecutorFactory};
use serde_json::{Value, json};

/// The RPC's state with the C-Chain's storage partition undone: `eth_getStorageAt` partitions the
/// key it is given, so a key with the partition bit set (the raw key pre-Apricot Phase 1
/// metering reads, or a multicoin balance) can't be read through it. Those slots hold only
/// multicoin balances, which the replayed blocks don't touch: they read as zero.
#[derive(Debug)]
struct PartitionedState(RpcState);

impl evm2::evm::Database for PartitionedState {
    type Error = <RpcState as evm2::evm::Database>::Error;

    fn get_account(
        &mut self,
        address: &alloy_primitives::Address,
    ) -> Result<Option<evm2::evm::AccountInfo>, Self::Error> {
        self.0.get_account(address)
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<evm2::bytecode::Bytecode, Self::Error> {
        self.0.get_code_by_hash(code_hash)
    }

    fn get_storage(
        &mut self,
        address: &alloy_primitives::Address,
        key: &alloy_primitives::U256,
    ) -> Result<alloy_primitives::U256, Self::Error> {
        if megarpc_chain_avalanche::evm::storage_key(*key) != *key {
            return Ok(alloy_primitives::U256::ZERO);
        }
        self.0.get_storage(address, key)
    }

    fn get_block_hash(&mut self, number: &alloy_primitives::U256) -> Result<B256, Self::Error> {
        self.0.get_block_hash(number)
    }
}

/// A block as the replay executes it.
struct Block {
    header: AvalancheHeader,
    hash: B256,
    txs: Vec<Recovered<TransactionSigned>>,
}

async fn fetch_block(rpc: &JsonRpc, number: u64) -> Result<Block> {
    let mut raw: Value = call(rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), true]))
        .await?
        .ok_or_else(|| eyre!("no block {number}"))?;
    let hash: B256 = serde_json::from_value(raw["hash"].clone())?;
    let txs_json = raw["transactions"].as_array_mut().map(std::mem::take).unwrap_or_default();
    let mut txs = Vec::with_capacity(txs_json.len());
    for tx in txs_json {
        let tx: alloy_rpc_types_eth::Transaction<EthereumTxEnvelope<TxEip4844>> =
            serde_json::from_value(tx).wrap_err("decoding a transaction")?;
        let tx: TransactionSigned = tx.inner.into_inner();
        let signer = tx.recover_signer().map_err(|e| eyre!("recovering a sender of block {number}: {e}"))?;
        txs.push(Recovered::new_unchecked(tx, signer));
    }
    let header: AvalancheHeader = serde_json::from_value(raw).wrap_err("decoding the header")?;
    if header.hash_slow() != hash {
        return Err(eyre!("block {number} hashes to {} locally, {hash} on the RPC", header.hash_slow()));
    }
    Ok(Block { header, hash, txs })
}

/// Headers by number, fetched once.
struct Headers<'a> {
    rpc: &'a JsonRpc,
    runtime: &'a tokio::runtime::Runtime,
    cache: HashMap<u64, AvalancheHeader>,
}

impl Headers<'_> {
    fn get(&mut self, number: u64) -> Result<AvalancheHeader> {
        if let Some(h) = self.cache.get(&number) {
            return Ok(h.clone());
        }
        let raw: Value = self
            .runtime
            .block_on(call(self.rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), false])))?
            .ok_or_else(|| eyre!("no block {number}"))?;
        let header: AvalancheHeader = serde_json::from_value(raw)?;
        self.cache.insert(number, header.clone());
        Ok(header)
    }

    /// The first header after `number` that settles it.
    fn settler(&mut self, number: u64) -> Result<Option<AvalancheHeader>> {
        for n in number + 1..=number + 64 {
            let header = match self.get(n) {
                Ok(h) => h,
                Err(_) => return Ok(None),
            };
            let settled = header.settled();
            if !settled.is_self() && settled.height >= number {
                return Ok((settled.height == number).then_some(header));
            }
        }
        Ok(None)
    }

    /// Block `number`'s executed gas time: from its own header if it settled itself, else as the
    /// header settling it records.
    fn gas_time(&mut self, chain: &AvalancheChain, number: u64) -> Result<Option<GasTime>> {
        let header = self.get(number)?;
        let fortuna = chain.is_active(Fork::Fortuna, header.inner.timestamp);
        if header.settled().is_self() && !chain.is_active(Fork::Helicon, header.inner.timestamp) {
            return Ok(Some(gastime::synchronous(&header, fortuna)?));
        }
        if let Some(settler) = self.settler(number)? {
            return Ok(Some(gastime::settled(&header, &settler, fortuna)?));
        }
        // A later header settled several blocks at once, this one among them: step the clock from
        // the latest earlier block a header settles, through each block after it by the gas it
        // consumed (as SAE's clock runs).
        for start in (number.saturating_sub(64)..number).rev() {
            let start_header = self.get(start)?;
            let Some(settler) = self.settler(start)? else { continue };
            let start_fortuna = chain.is_active(Fork::Fortuna, start_header.inner.timestamp);
            let mut clock = gastime::settled(&start_header, &settler, start_fortuna)?;
            for b in start + 1..=number {
                let h = self.get(b)?;
                let fortuna = chain.is_active(Fork::Fortuna, h.inner.timestamp);
                let (unix, nanos) = gastime::block_time(&h);
                clock.before_block(unix, nanos);
                let (target, config) = gastime::config_after(&h, fortuna);
                clock.after_block(self.consumed(chain, b)?, target, config)?;
            }
            return Ok(Some(clock));
        }
        Ok(None)
    }

    /// Whether a later header settled a block past `number` (settling it with others).
    fn settled_past(&mut self, number: u64) -> Result<bool> {
        for n in number + 1..=number + 64 {
            match self.get(n) {
                Ok(header) if !header.settled().is_self() && header.settled().height > number => return Ok(true),
                Ok(_) => {}
                Err(_) => return Ok(false),
            }
        }
        Ok(false)
    }

    /// The gas block `number` consumed (SAE's `GasConsumed`): its receipts' and its atomic
    /// transactions'.
    fn consumed(&mut self, chain: &AvalancheChain, number: u64) -> Result<u64> {
        let block = self.runtime.block_on(fetch_block(self.rpc, number))?;
        let receipts = receipts(self.runtime, self.rpc, number, &block)?;
        let gas = receipts.last().map_or(0, |r| r.cumulative_gas_used.to::<u64>());
        let ap5 = chain.rules(block.header.inner.timestamp).ap5;
        let atomic: u64 = megarpc_chain_avalanche::atomic::parse(&block.header.ext_data, ap5)
            .map_err(|e| eyre!("block {number}'s atomic transactions: {e:?}"))?
            .iter()
            .map(|t| t.gas())
            .sum();
        Ok(gas + atomic)
    }
}

/// The block's receipts as the RPC serves them.
fn receipts(runtime: &tokio::runtime::Runtime, rpc: &JsonRpc, number: u64, block: &Block) -> Result<Vec<RpcReceipt>> {
    if let Ok(Some(all)) =
        runtime.block_on(call::<Vec<RpcReceipt>>(rpc, "eth_getBlockReceipts", json!([format!("{number:#x}")])))
    {
        return Ok(all);
    }
    block
        .txs
        .iter()
        .map(|tx| {
            runtime
                .block_on(call(rpc, "eth_getTransactionReceipt", json!([tx.tx_hash()])))?
                .ok_or_else(|| eyre!("no receipt for {}", tx.tx_hash()))
        })
        .collect()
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
    let factory = AvalancheBlockExecutorFactory::new(chain.clone());
    let mut headers = Headers { rpc: &rpc, runtime: &runtime, cache: HashMap::new() };

    let mut clean = true;
    for number in blocks {
        let block = runtime.block_on(fetch_block(&rpc, number))?;
        let header = &block.header;
        let h = &header.inner;
        let rules = chain.rules(h.timestamp);
        let parent = headers.get(number - 1)?;
        let mut mismatches = Vec::new();

        // The ext data the header commits to (before Apricot Phase 1, the fixed table).
        let data_hash = keccak256(alloy_rlp::encode(&header.ext_data));
        if rules.ap1 {
            if data_hash != header.ext.ext_data_hash {
                mismatches.push(format!("ext data hash {data_hash} (header {})", header.ext.ext_data_hash));
            }
        } else {
            let want = chain.fixed_ext_data_hash(number).unwrap_or_else(|| keccak256(alloy_rlp::encode(Bytes::new())));
            if data_hash != want || !header.ext.ext_data_hash.is_zero() {
                mismatches
                    .push(format!("ext data hash {data_hash} (fixed {want}, header {})", header.ext.ext_data_hash));
            }
        }
        let tx_root = calculate_transaction_root(&block.txs.iter().map(|t| t.inner().clone()).collect::<Vec<_>>());
        if tx_root != h.transactions_root {
            mismatches.push(format!("transactions root {tx_root} (header {})", h.transactions_root));
        }

        // The parent's record: its time, and (from Helicon) its executed gas time, from the header
        // that settles it.
        let parent_gas_time = if rules.helicon {
            headers.gas_time(&chain, number - 1)?.ok_or_else(|| eyre!("no header settles block {}", number - 1))?
        } else {
            gastime::synchronous(&parent, rules.fortuna)?
        };
        let parent_record =
            Executed { hash: h.parent_hash, timestamp: parent.inner.timestamp, gas_time: parent_gas_time };
        let base_fee = megarpc_chain_avalanche::executor::base_fee(&chain, header, Some(&parent_record))?;

        let mut ctx = AvalancheExecutionCtx::new(&chain, header.clone(), block.hash, Some(parent_record))
            .map_err(|e| eyre!("block {number}'s ext data: {e}"))?;
        ctx.tx_count_hint = Some(block.txs.len());
        let atomic = ctx.atomic.clone();
        let state = PartitionedState(RpcState::new(rpc.clone(), handle.clone(), number - 1));
        let evm = factory.evm_with_database(state, evm_env(&chain, header, base_fee));
        let mut executor = factory.create_executor(evm, ctx);
        executor.apply_pre_execution_changes()?;
        for tx in &block.txs {
            executor.execute_transaction(tx.as_recovered_ref())?;
        }
        let finished = executor.finish_avalanche()?;
        let output = finished.output;

        // From Helicon the header commits to the blocks it settles: check the block's own gas,
        // receipts and bloom through the receipts and state, and its gas time against the
        // header settling it.
        let mut compared = h.clone();
        if rules.helicon {
            let with_bloom: Vec<_> = output.result.receipts.iter().map(TxReceipt::with_bloom_ref).collect();
            compared.gas_used = output.result.gas_used;
            compared.receipts_root = calculate_receipt_root(&with_bloom);
            compared.logs_bloom = with_bloom.iter().fold(Bloom::ZERO, |b, r| b | r.bloom_ref());
            {
                let clock = finished.executed.gas_time;
                match headers.settler(number)? {
                    Some(settler) if settler.settled() != clock.settled(number) => mismatches.push(format!(
                        "gas time {:?} (block {} records {:?})",
                        clock.settled(number),
                        settler.inner.number,
                        settler.settled()
                    )),
                    Some(_) => {}
                    // Settled with later blocks at once: its gas time shows in the next settled
                    // block's, which steps the clock through it.
                    None if headers.settled_past(number)? => {}
                    None => mismatches.push("no header settles the block yet".to_owned()),
                }
            }
        }
        let expected = receipts(&runtime, &rpc, number, &block)?;
        let mut report = compare_outcome(&rpc, &handle, &compared, &output, &expected)?;
        report.mismatches.splice(0..0, mismatches);
        let verdict = if report.mismatches.is_empty() { "matches" } else { "DIFFERS" };
        let upgrade = Fork::ALL.iter().rev().find(|f| chain.is_active(**f, h.timestamp));
        println!(
            "block {number} ({upgrade:?}, base fee {base_fee}): {verdict} ({} txs, {} atomic, {} accounts, {} slots checked)",
            block.txs.len(),
            atomic.len(),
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
