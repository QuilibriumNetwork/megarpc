//! What the replay and production checks share: the chain's blocks, receipts and state from an
//! archive RPC, and the comparisons with ours.

#![allow(dead_code, unreachable_pub)]

use alloy_consensus::proofs::calculate_receipt_root;
use alloy_consensus::{Block, Header, TxReceipt};
use alloy_primitives::{Address, B256, Bloom, Bytes, KECCAK256_EMPTY, U64, U256, keccak256};
use evm2::block::BundleState;
use eyre::{Result, eyre};
use megarpc_chain_arbitrum::receipt::ArbReceipt;
use megarpc_chain_arbitrum::rpc;
use megarpc_chain_arbitrum::tx::ArbTxEnvelope;
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde::Deserialize;
use serde_json::{Value, json};

/// Arbitrum One's, or `ARB_CHAIN_ID`'s (Arbitrum Sepolia is 421614).
pub fn chain_id() -> u64 {
    std::env::var("ARB_CHAIN_ID").ok().and_then(|id| id.parse().ok()).unwrap_or(42_161)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainReceipt {
    pub transaction_hash: B256,
    pub status: Option<U64>,
    pub cumulative_gas_used: U64,
    pub gas_used: U64,
    pub gas_used_for_l1: Option<U64>,
    pub logs: Vec<ChainLog>,
}

#[derive(Debug, Deserialize)]
pub struct ChainLog {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
}

pub struct Chain {
    pub rpc: JsonRpc,
    pub runtime: tokio::runtime::Runtime,
}

impl Chain {
    pub fn new(url: String) -> Result<Self> {
        Ok(Self { rpc: JsonRpc::new([url]), runtime: tokio::runtime::Runtime::new()? })
    }

    pub fn get(&self, method: &str, params: Value) -> Result<Value> {
        self.runtime.block_on(call::<Value>(&self.rpc, method, params))?.ok_or_else(|| eyre!("{method}: no result"))
    }

    pub fn block(&self, number: u64) -> Result<Block<ArbTxEnvelope>> {
        rpc::block(&self.get("eth_getBlockByNumber", json!([format!("{number:#x}"), true]))?)
    }

    pub fn header(&self, number: u64) -> Result<Header> {
        Ok(serde_json::from_value(self.get("eth_getBlockByNumber", json!([format!("{number:#x}"), false]))?)?)
    }

    /// The block's receipts (per transaction where the RPC serves no whole blocks').
    pub fn receipts(&self, number: u64, txs: &[ArbTxEnvelope]) -> Result<Vec<ChainReceipt>> {
        match self.get("eth_getBlockReceipts", json!([format!("{number:#x}")])) {
            Ok(all) => Ok(serde_json::from_value(all)?),
            Err(_) => txs
                .iter()
                .map(|tx| Ok(serde_json::from_value(self.get("eth_getTransactionReceipt", json!([tx.hash()]))?)?))
                .collect(),
        }
    }

    /// Every account and slot `state` changed, against the chain's after block `number` (read 16
    /// at a time); the accounts and slots compared. Whether each account exists is compared too
    /// (by proof: geth proves a missing account with a zero code hash), since an empty account
    /// and a missing one read alike but make different state roots.
    pub fn compare_state(
        &self,
        number: u64,
        state: &BundleState,
        mismatches: &mut Vec<String>,
    ) -> Result<(usize, usize)> {
        let at = format!("{number:#x}");
        let verbose = std::env::var_os("REPLAY_VERBOSE").is_some();
        // `REPLAY_NO_PROOFS`: skip the existence check for RPCs that refuse old proofs
        // (balances, nonces, code and storage are still compared).
        let proofs = std::env::var_os("REPLAY_NO_PROOFS").is_none();
        let mut reads: Vec<(&str, Value, String)> = Vec::new();
        for (address, account) in &state.state {
            let (balance, nonce, code_hash) =
                account.info.as_ref().map_or((U256::ZERO, 0, KECCAK256_EMPTY), |i| (i.balance, i.nonce, i.code_hash));
            if verbose {
                println!("  changed {address}: balance {balance} nonce {nonce} storage {}", account.storage.len());
            }
            reads.push(("eth_getBalance", json!([address, at]), format!("{address}: balance {balance:#x}")));
            reads.push(("eth_getTransactionCount", json!([address, at]), format!("{address}: nonce {nonce:#x}")));
            reads.push(("eth_getCode", json!([address, at]), format!("{address}: code {code_hash}")));
            if proofs {
                reads.push((
                    "eth_getProof",
                    json!([address, [], at]),
                    format!("{address}: exists {}", account.info.is_some()),
                ));
            }
            for (slot, value) in &account.storage {
                reads.push((
                    "eth_getStorageAt",
                    json!([address, B256::from(*slot), at]),
                    format!("{address}[{slot:#x}]: {:#x}", value.present_value()),
                ));
            }
        }
        let accounts = state.state.len();
        let slots = reads.len() - (if proofs { 4 } else { 3 }) * accounts;
        let results: Vec<Result<Option<Value>>> = self.runtime.block_on(async {
            use futures::StreamExt;
            futures::stream::iter(
                reads.iter().map(|(method, params, _)| call::<Value>(&self.rpc, method, params.clone())),
            )
            .buffered(16)
            .collect()
            .await
        });
        for ((method, _, ours), chain) in reads.iter().zip(results) {
            let chain = chain?.unwrap_or(Value::Null);
            let (what, value) = ours.rsplit_once(' ').expect("a labelled value");
            let matches = if *method == "eth_getProof" {
                let code_hash: B256 = serde_json::from_value(chain["codeHash"].clone())?;
                format!("{}", !code_hash.is_zero()) == value
            } else if *method == "eth_getCode" {
                let code: Bytes = serde_json::from_value(chain.clone())?;
                format!("{}", keccak256(&code)) == value
            } else {
                let chain: U256 = serde_json::from_value(chain.clone())?;
                format!("{chain:#x}") == value
            };
            if !matches {
                mismatches.push(format!("{what} {value} (chain {chain})"));
            }
        }
        Ok((accounts, slots))
    }
}

/// Our receipts against the chain's and the header's commitments.
pub fn compare_receipts(
    header: &Header,
    ours: &[ArbReceipt],
    l1_gas: &[u64],
    gas_used: u64,
    chain: &[ChainReceipt],
    mismatches: &mut Vec<String>,
) {
    if gas_used != header.gas_used {
        mismatches.push(format!("gas used {gas_used} (header {})", header.gas_used));
    }
    let with_bloom: Vec<_> = ours.iter().map(TxReceipt::with_bloom_ref).collect();
    let root = calculate_receipt_root(&with_bloom);
    if root != header.receipts_root {
        mismatches.push(format!("receipts root {root} (header {})", header.receipts_root));
    }
    let bloom = ours.iter().fold(Bloom::ZERO, |b, r| b | r.bloom());
    if bloom != header.logs_bloom {
        mismatches.push("logs bloom".into());
    }
    if ours.len() != chain.len() {
        mismatches.push(format!("{} receipts (chain {})", ours.len(), chain.len()));
    }
    let mut previous = 0;
    for (i, ((ours, l1_gas), chain)) in ours.iter().zip(l1_gas).zip(chain).enumerate() {
        let mut differ = |what: String| mismatches.push(format!("tx {i} {}: {what}", chain.transaction_hash));
        if let Some(status) = chain.status
            && ours.success != !status.is_zero()
        {
            differ(format!("status {} (chain {status})", ours.success));
        }
        if ours.cumulative_gas_used != chain.cumulative_gas_used.to::<u64>() {
            differ(format!("gas {} (chain {})", ours.cumulative_gas_used - previous, chain.gas_used.to::<u64>()));
        }
        previous = ours.cumulative_gas_used;
        if let Some(l1) = chain.gas_used_for_l1
            && *l1_gas != l1.to::<u64>()
        {
            differ(format!("L1 gas {l1_gas} (chain {l1})"));
        }
        if ours.logs.len() != chain.logs.len() {
            differ(format!("{} logs (chain {})", ours.logs.len(), chain.logs.len()));
            // Where they part: the first log that isn't the chain's.
            let first = ours
                .logs
                .iter()
                .zip(&chain.logs)
                .position(|(a, b)| a.address != b.address || a.topics() != b.topics.as_slice());
            let at = first.unwrap_or(ours.logs.len().min(chain.logs.len()));
            let show =
                |l: Option<(&Address, &[B256])>| l.map_or("none".to_string(), |(a, t)| format!("{a} {:?}", t.first()));
            differ(format!(
                "  first different log {at}: ours {} chain {}",
                show(ours.logs.get(at).map(|l| (&l.address, l.topics()))),
                show(chain.logs.get(at).map(|l| (&l.address, l.topics.as_slice())))
            ));
            continue;
        }
        for (j, (a, b)) in ours.logs.iter().zip(&chain.logs).enumerate() {
            if a.address != b.address || a.topics() != b.topics.as_slice() || a.data.data != b.data {
                differ(format!("log {j} differs"));
            }
        }
    }
}

pub fn kinds(txs: &[ArbTxEnvelope]) -> String {
    txs.iter().map(|tx| format!("{:#x}", alloy_eips::Typed2718::ty(tx))).collect::<Vec<_>>().join(" ")
}
