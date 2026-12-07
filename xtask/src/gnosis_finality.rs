//! `cargo xtask gnosis-finality --rpc <archive>`: computes the blocks on
//! Gnosis mainnet that start with the validator set contract's
//! `finalizeChange()` (`MAINNET_FINALIZE_CHANGE_BLOCKS` in chain-gnosis).
//!
//! A validator set change is signalled at block S, by the chainspec
//! switching to a validator contract or by the contract's
//! `InitiateChange(parent_hash, new_set)` event.
//!
//! - With POSDAO's reporting contract (from block 9,186,425), AuRa waits for
//!   finality (Nethermind's `AuRaBlockFinalizationManager`, Erigon's
//!   `rolling_finality.go`): S is final at the first block F at which more
//!   than half of the current validators have sealed a block in S..=F, and
//!   `finalizeChange()` runs at the start of F + 1. A signal while another
//!   change is pending is ignored.
//! - With the earlier safe contract, every change was applied at the start
//!   of S + 1, as the contract's `finalized()` flag shows.
//!
//! Each result is checked against the contract's own record of when it
//! applied the change (`finalized()` flipping, `validatorSetApplyBlock()`).

use alloy_primitives::{Address, B256, U256, address, hex, keccak256};
use serde_json::{Value, json};

const INITIATE_CHANGE: &str = "0x55252fa6eee4741b4e24a74a70e9c11fd2c2281df8d6ea13126ff845f7825c89";
const MERGE_BLOCK: u64 = 25_349_537;
/// The genesis validator list.
const GENESIS_VALIDATORS: [Address; 1] = [address!("0xcace5b3c29211740e595850e80478416ee77ca21")];
/// The chainspec's validator contracts: the reporting-free safe contract,
/// then POSDAO's ValidatorSetAuRa.
const ERAS: [(u64, Address); 2] = [
    (1_300, address!("0x22e1229a2c5b95a60983b5577f745a603284f535")),
    (9_186_425, address!("0xB87BE9f7196F2AE084Ca1DE6af5264292976e013")),
];

struct Rpc {
    http: reqwest::Client,
    url: String,
}

impl Rpc {
    async fn batch(&self, calls: &[(&str, Value)]) -> Result<Vec<Value>, String> {
        let body: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(id, (method, params))| json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
            .collect();
        let mut delay = std::time::Duration::from_secs(1);
        for attempt in 0.. {
            let response = match self.http.post(&self.url).json(&body).send().await {
                Ok(r) => r.json::<Vec<Value>>().await.map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            match response {
                Ok(mut answers) => {
                    answers.sort_by_key(|a| a["id"].as_u64());
                    return answers
                        .into_iter()
                        .map(|a| a.get("result").cloned().ok_or_else(|| format!("{}", a["error"])))
                        .collect();
                }
                Err(e) if attempt < 6 => {
                    eprintln!("  retrying after {e}");
                    tokio::time::sleep(delay).await;
                    delay *= 2;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("the loop returns")
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        Ok(self.batch(&[(method, params)]).await?.remove(0))
    }

    async fn eth_call(&self, to: Address, signature: &str, at: u64) -> Result<Vec<u8>, String> {
        let data = format!("0x{}", hex::encode(&keccak256(signature)[..4]));
        let out = self.call("eth_call", json!([{ "to": to, "data": data }, format!("{at:#x}")])).await?;
        hex::decode(out.as_str().unwrap_or_default()).map_err(|e| e.to_string())
    }

    /// The sealers of blocks `from..from + count`.
    async fn sealers(&self, from: u64, count: u64) -> Result<Vec<Address>, String> {
        let calls: Vec<_> =
            (from..from + count).map(|n| ("eth_getBlockByNumber", json!([format!("{n:#x}"), false]))).collect();
        self.batch(&calls)
            .await?
            .into_iter()
            .map(|b| b["miner"].as_str().unwrap_or_default().parse::<Address>().map_err(|e| e.to_string()))
            .collect()
    }
}

/// ABI-decodes a returned `address[]`.
fn decode_addresses(data: &[u8]) -> Vec<Address> {
    if data.len() < 64 {
        return Vec::new();
    }
    let offset = U256::from_be_slice(&data[0..32]).saturating_to::<usize>();
    let len = U256::from_be_slice(&data[offset..offset + 32]).saturating_to::<usize>();
    (0..len).map(|i| Address::from_slice(&data[offset + 32 + i * 32 + 12..offset + 64 + i * 32])).collect()
}

struct Signal {
    block: u64,
    contract: Address,
    new_set: Vec<Address>,
}

async fn signals(rpc: &Rpc) -> Result<Vec<Signal>, String> {
    let mut out = Vec::new();
    for (i, (from, contract)) in ERAS.iter().enumerate() {
        let to = ERAS.get(i + 1).map_or(MERGE_BLOCK - 1, |(next, _)| next - 1);
        // Switching to the contract signals its initial set.
        let initial = decode_addresses(&rpc.eth_call(*contract, "getValidators()", *from).await?);
        out.push(Signal { block: *from, contract: *contract, new_set: initial });
        let logs = rpc
            .call(
                "eth_getLogs",
                json!([{ "fromBlock": format!("{from:#x}"), "toBlock": format!("{to:#x}"),
                         "address": contract, "topics": [INITIATE_CHANGE] }]),
            )
            .await?;
        for log in logs.as_array().into_iter().flatten() {
            let block = u64::from_str_radix(log["blockNumber"].as_str().unwrap_or("0x0").trim_start_matches("0x"), 16)
                .map_err(|e| e.to_string())?;
            let parent: B256 = log["topics"][1].as_str().unwrap_or_default().parse().map_err(|e| format!("{e}"))?;
            let header = rpc.call("eth_getBlockByNumber", json!([format!("{block:#x}"), false])).await?;
            if header["parentHash"].as_str().and_then(|h| h.parse::<B256>().ok()) != Some(parent) {
                eprintln!("  block {block}: InitiateChange for another parent; not a signal");
                continue;
            }
            let data = hex::decode(log["data"].as_str().unwrap_or_default()).map_err(|e| e.to_string())?;
            out.push(Signal { block, contract: *contract, new_set: decode_addresses(&data) });
        }
    }
    out.sort_by_key(|s| s.block);
    Ok(out)
}

/// The first block at or after `signal` by which more than half of
/// `validators` have sealed a block since `signal`.
async fn finality(rpc: &Rpc, signal: u64, validators: usize) -> Result<u64, String> {
    let need = validators / 2 + 1;
    let mut seen = std::collections::HashSet::new();
    let mut next = signal;
    loop {
        let chunk = (validators as u64 * 2).clamp(8, 100);
        for (i, sealer) in rpc.sealers(next, chunk).await?.into_iter().enumerate() {
            seen.insert(sealer);
            if seen.len() >= need {
                return Ok(next + i as u64);
            }
        }
        next += chunk;
    }
}

/// Whether the contract's state at `block` shows the change applied in
/// `block` (and not before).
async fn applied_at(rpc: &Rpc, contract: Address, block: u64, new_set: &[Address]) -> Result<Option<bool>, String> {
    if contract == ERAS[1].1 {
        // A new staking epoch's set records where it applied; a mid-epoch
        // change (a validator removed) only shows in the list itself.
        let at = U256::from_be_slice(&rpc.eth_call(contract, "validatorSetApplyBlock()", block).await?);
        if at == U256::from(block) {
            return Ok(Some(true));
        }
        let before = decode_addresses(&rpc.eth_call(contract, "getValidators()", block - 1).await?);
        let after = decode_addresses(&rpc.eth_call(contract, "getValidators()", block).await?);
        if before != after {
            return Ok(Some(after == new_set));
        }
        // The switch to the contract itself isn't recorded.
        return Ok(if at.is_zero() { None } else { Some(false) });
    }
    let before = rpc.eth_call(contract, "finalized()", block - 1).await?;
    let after = rpc.eth_call(contract, "finalized()", block).await?;
    let flag = |b: &[u8]| b.last().copied() == Some(1);
    Ok(Some(!flag(&before) && flag(&after)))
}

pub(crate) fn run(args: &[String]) -> Result<bool, String> {
    let url = match args {
        [flag, url] if flag == "--rpc" => url.clone(),
        _ => return Err("usage: cargo xtask gnosis-finality --rpc <Gnosis archive RPC>".into()),
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let rpc = Rpc { http: reqwest::Client::new(), url };
        let signals = signals(&rpc).await?;
        println!("{} validator set signals before the merge", signals.len());
        let mut current = GENESIS_VALIDATORS.to_vec();
        let mut pending_until = None;
        let mut blocks = Vec::new();
        let mut ok = true;
        for signal in signals {
            if pending_until.is_some_and(|f| signal.block <= f) {
                println!("  block {}: ignored, a change is pending", signal.block);
                continue;
            }
            let final_at = if signal.contract == ERAS[0].1 {
                signal.block
            } else {
                finality(&rpc, signal.block, current.len()).await?
            };
            let apply = final_at + 1;
            let check = applied_at(&rpc, signal.contract, apply, &signal.new_set).await?;
            println!(
                "  signal {} ({} -> {} validators): final at {final_at}, finalizeChange at {apply} [{}]",
                signal.block,
                current.len(),
                signal.new_set.len(),
                match check {
                    Some(true) => "contract agrees",
                    Some(false) => "CONTRACT DISAGREES",
                    None => "not recorded",
                }
            );
            ok &= check != Some(false);
            blocks.push(apply);
            current = signal.new_set;
            pending_until = Some(final_at);
        }
        println!("\npub(crate) const MAINNET_FINALIZE_CHANGE_BLOCKS: &[u64] = &[");
        for chunk in blocks.chunks(8) {
            let line: Vec<_> = chunk.iter().map(|b| b.to_string()).collect();
            println!("    {},", line.join(", "));
        }
        println!("];");
        Ok(ok)
    })
}
