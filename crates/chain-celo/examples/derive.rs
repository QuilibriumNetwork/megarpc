//! Derives Celo's blocks (mainnet, or Celo Sepolia from Ethereum Sepolia: the chain is the L2 RPC's)
//! from L1 with kona's derivation pipeline and Celo's EigenDA alt-DA layer (`crates/eigenda`, as
//! the node runs them), and compares each with the chain. The
//! L2 RPC is read through kona's view of a Celo node (`megarpc_chain_celo::derive::kona_block_view`:
//! blocks without CIP-64 transactions, which OP's RPC types can't parse).
//!
//! ```sh
//! cargo run --release -p megarpc-chain-celo --example derive -- \
//!     <l1-rpc> <beacon-api> <celo-rpc> <eigenda-cache-dir> [<from-l2-block> [<blocks>]]
//! ```
//!
//! The pipeline starts from a safe L2 block (by default the chain's safe head less 600 blocks, so
//! its batches' blobs are still on the beacon API), walks L1 back by the channel timeout as a
//! node's reset does, and reads every batcher transaction from there: calldata and blobs (checked
//! against their versioned hashes), channels, frames, singular and span batches. Each block's
//! payload attributes must match the canonical block: its transactions (the L1 info deposit, user
//! deposits, upgrade deposits and the batch's transactions, by hash), timestamp, fee recipient,
//! prev randao, gas limit, parent beacon block root and the EIP-1559 parameters (and Jovian's
//! minimum base fee) in its extra data. The pipeline then continues from the canonical block.

use std::sync::Arc;

use alloy_primitives::{B256, Bytes, keccak256};
use alloy_provider::RootProvider;
use eyre::{bail, eyre};
use kona_derive::{Pipeline, PipelineError, PipelineErrorKind, Signal, SignalReceiver, StepResult};
use kona_protocol::{BatchValidationProvider, OpAttributesWithParent};
use kona_providers_alloy::{
    AlloyChainProvider, AlloyL2ChainProvider, BufferedAlloyL2ChainProvider, OnlineBeaconClient, OnlineBlobProvider,
    OnlinePipeline,
};
use megarpc_node_core::rpc::JsonRpc;
use op_alloy_network::Optimism;
use serde_json::{Value, json};

const CACHE: usize = 1024;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || eyre!("usage: derive <l1-rpc> <beacon-api> <celo-rpc> <eigenda-cache-dir> [<from-l2-block> [<blocks>]]");
    let [l1, beacon, l2, cache, rest @ ..] = &args[..] else { return Err(usage()) };
    let rpc = JsonRpc::new([l2.clone()]);
    let chain_id = hex_u64(&rpc.call::<Value>("eth_chainId", json!([])).await?.ok_or_else(usage)?);
    let rollup = Arc::new(megarpc_chain_celo::node::spec::rollup_config(chain_id)?);
    let l1_chain = Arc::new(
        kona_registry::L1_CONFIGS
            .get(&rollup.l1_chain_id)
            .cloned()
            .ok_or_else(|| eyre!("no L1 config for chain {}", rollup.l1_chain_id))?,
    );
    let from = match rest.first() {
        Some(n) => n.parse()?,
        None => {
            let safe: Value = rpc.call("eth_getBlockByNumber", json!(["safe", false])).await?.ok_or_else(usage)?;
            hex_u64(&safe["number"]) - 600
        }
    };
    let blocks: u64 = rest.get(1).map(|n| n.parse()).transpose()?.unwrap_or(30);

    let chain_provider = AlloyChainProvider::new(
        RootProvider::new_http(l1.parse()?),
        std::num::NonZeroUsize::new(CACHE).expect("nonzero"),
        true,
    );
    let mut l2_provider = BufferedAlloyL2ChainProvider::new(
        kona_providers_local::BufferedL2Provider::new(rollup.clone(), CACHE, 64),
        AlloyL2ChainProvider::new(konas_view(rpc.clone())?.provider_op(), rollup.clone(), CACHE),
    );
    let l1_source = megarpc_chain_op::driver::L1Source::Rpc(l1.parse()?);
    let extensions = megarpc_chain_celo::derive::extensions(&rollup, &l1_source, cache.into())?;
    let blob_provider = OnlineBlobProvider::init(OnlineBeaconClient::new_http(beacon.clone()))
        .await
        .map_err(|e| eyre!("beacon API: {e}"))?;
    let dependency_set = kona_registry::DEPENDENCY_SETS.get(&chain_id).cloned().map(Arc::new);

    let mut cursor = l2_provider.l2_block_info_by_number(from).await?;
    println!("chain {chain_id}: deriving {blocks} blocks after {from} (L1 origin {})", cursor.l1_origin.number);
    let mut pipeline = OnlinePipeline::new(
        rollup.clone(),
        l1_chain,
        cursor,
        Default::default(),
        blob_provider,
        chain_provider,
        l2_provider.clone(),
        dependency_set,
        extensions,
    )
    .await
    .map_err(|e| eyre!("pipeline reset: {e}"))?;

    let mut checked = 0;
    let mut differ = 0;
    while checked < blocks {
        match pipeline.step(cursor).await {
            StepResult::PreparedAttributes => {
                let derived = pipeline.next().ok_or_else(|| eyre!("prepared attributes went missing"))?;
                let number = derived.parent.block_info.number + 1;
                let mismatches = compare(&rpc, &rollup, &derived, number).await?;
                let txs = derived.attributes.transactions.as_ref().map_or(0, Vec::len);
                let origin = derived.derived_from.map_or(0, |b| b.number);
                if mismatches.is_empty() {
                    println!("block {number}: matches ({txs} txs, derived from L1 {origin})");
                } else {
                    differ += 1;
                    println!("block {number}: DIFFERS ({txs} txs, derived from L1 {origin})");
                    for m in &mismatches {
                        println!("  {m}");
                    }
                }
                checked += 1;
                cursor = l2_provider.l2_block_info_by_number(number).await?;
            }
            StepResult::AdvancedOrigin => {}
            StepResult::OriginAdvanceErr(e) | StepResult::StepFailed(e) => match e {
                PipelineErrorKind::Temporary(PipelineError::Eof | PipelineError::NotEnoughData) => {}
                PipelineErrorKind::Temporary(e) => {
                    tracing::warn!(error = %e, "temporary derivation error; retrying");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                PipelineErrorKind::Reset(e) => {
                    tracing::warn!(error = %e, "derivation asked for a reset");
                    pipeline
                        .signal(Signal::Reset(kona_derive::ResetSignal { l2_safe_head: cursor }))
                        .await
                        .map_err(|e| eyre!("pipeline reset: {e}"))?;
                }
                PipelineErrorKind::Critical(e) => bail!("derivation failed: {e}"),
            },
        }
    }
    println!("{} of {checked} derived blocks match the chain", checked - differ);
    if differ > 0 {
        bail!("{differ} derived blocks differ from the chain");
    }
    Ok(())
}

/// How the derived attributes for block `number` differ from the canonical block.
async fn compare(
    rpc: &JsonRpc,
    rollup: &kona_genesis::RollupConfig,
    derived: &OpAttributesWithParent,
    number: u64,
) -> eyre::Result<Vec<String>> {
    let block: Value = rpc
        .call("eth_getBlockByNumber", json!([format!("{number:#x}"), false]))
        .await?
        .ok_or_else(|| eyre!("no block {number}"))?;
    let mut mismatches = Vec::new();
    let mut check = |what: &str, ours: String, chain: String| {
        if ours != chain {
            mismatches.push(format!("{what}: {ours} (chain {chain})"));
        }
    };
    let attributes = &derived.attributes;
    let payload = &attributes.payload_attributes;
    check("parent", derived.parent.block_info.hash.to_string(), str_field(&block, "parentHash"));
    check("timestamp", payload.timestamp.to_string(), hex_u64(&block["timestamp"]).to_string());
    check("fee recipient", payload.suggested_fee_recipient.to_string().to_lowercase(), str_field(&block, "miner"));
    check("prev randao", payload.prev_randao.to_string(), str_field(&block, "mixHash"));
    check(
        "gas limit",
        attributes.gas_limit.map_or("none".into(), |g| g.to_string()),
        hex_u64(&block["gasLimit"]).to_string(),
    );
    check(
        "parent beacon block root",
        payload.parent_beacon_block_root.map_or("none".into(), |r| r.to_string()),
        block["parentBeaconBlockRoot"].as_str().unwrap_or("none").to_owned(),
    );
    // Holocene's extra data: a version byte, then the EIP-1559 parameters (the chain's Canyon
    // defaults when the system config's are zero); Jovian's adds the minimum base fee.
    if let Some(params) = attributes.eip_1559_params {
        let mut extra = vec![u8::from(attributes.min_base_fee.is_some())];
        if params.is_zero() {
            let defaults = &rollup.chain_op_config;
            extra.extend_from_slice(&(defaults.eip1559_denominator_canyon as u32).to_be_bytes());
            extra.extend_from_slice(&(defaults.eip1559_elasticity as u32).to_be_bytes());
        } else {
            extra.extend_from_slice(params.as_slice());
        }
        if let Some(min) = attributes.min_base_fee {
            extra.extend_from_slice(&min.to_be_bytes());
        }
        check("extra data", Bytes::from(extra).to_string(), str_field(&block, "extraData"));
    }
    let ours: Vec<B256> = attributes.transactions.iter().flatten().map(keccak256).collect();
    let chain: Vec<B256> = block["transactions"]
        .as_array()
        .ok_or_else(|| eyre!("block {number} came without transactions"))?
        .iter()
        .map(|h| h.as_str().unwrap_or_default().parse())
        .collect::<Result<_, _>>()?;
    if ours != chain {
        let first = ours.iter().zip(&chain).position(|(a, b)| a != b).unwrap_or(ours.len().min(chain.len()));
        mismatches.push(format!(
            "transactions: {} derived, {} on the chain, first difference at index {first}",
            ours.len(),
            chain.len()
        ));
    }
    Ok(mismatches)
}

/// kona's view of a Celo node, over a Celo RPC.
fn konas_view(rpc: JsonRpc) -> eyre::Result<View> {
    let mut source = jsonrpsee::RpcModule::new(());
    for method in ["eth_getBlockByNumber", "eth_getBlockByHash", "eth_chainId"] {
        let rpc = rpc.clone();
        source.register_async_method(method, move |params, _, _| {
            let rpc = rpc.clone();
            async move {
                let params: Value = params.parse().unwrap_or(json!([]));
                let result: Option<Value> = rpc.call(method, params).await.map_err(|e| {
                    jsonrpsee::types::ErrorObjectOwned::owned(-32603, format!("{e:#}"), None::<()>)
                })?;
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(result.unwrap_or(Value::Null))
            }
        })?;
    }
    let mut view = source.clone();
    megarpc_chain_celo::derive::kona_block_view(&mut view, source)?;
    Ok(View(megarpc_node_core::InProcessRpc::new(view)))
}

struct View(megarpc_node_core::InProcessRpc);

impl View {
    fn provider_op(&self) -> RootProvider<Optimism> {
        RootProvider::<Optimism>::new(alloy_rpc_client::RpcClient::new(self.0.clone(), true))
    }
}

fn str_field(block: &Value, name: &str) -> String {
    block[name].as_str().unwrap_or_default().to_lowercase()
}

fn hex_u64(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().unwrap_or("0x0").trim_start_matches("0x"), 16).unwrap_or_default()
}
