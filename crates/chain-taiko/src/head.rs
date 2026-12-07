//! Following Taiko's head as L1 records it.
//!
//! Taiko's Inbox contract on Ethereum records the hash of the last L2
//! block whose proposal was proven and finalized (`getCoreState()`). Read at
//! L1's finalized block, that hash is as final as Ethereum is, and it
//! authenticates the whole L2 chain before it: the node fetches the blocks
//! from its peers and re-executes every one. Finalization trails the tip
//! by around half an hour; an L2 RPC, when configured, supplies a fresher
//! (trusted) head above it.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, address};
use eyre::{bail, eyre};
use megarpc_node_core::engine::Heads;
use megarpc_node_core::rpc::JsonRpc;
use megarpc_types::{BlockRef, CallOutcome, ContractCaller};
use serde_json::json;
use tokio::sync::watch;

/// `getCoreState()`.
const GET_CORE_STATE: [u8; 4] = [0x6a, 0xa6, 0xa0, 0x1a];

/// Taiko's Shasta Inbox on L1 for a Taiko network.
pub fn inbox(chain_id: u64) -> Option<Address> {
    match chain_id {
        167000 => Some(address!("0x6f21C543a4aF5189eBdb0723827577e1EF57ef1f")),
        167013 => Some(address!("0xeF4bB7A442Bd68150A3aa61A6a097B86b91700BF")),
        _ => None,
    }
}

/// Where the Inbox is read.
#[derive(Clone)]
pub enum L1 {
    /// An Ethereum chain this deployment runs, read at its finalized block.
    Node(Arc<dyn ContractCaller>),
    /// An L1 RPC, trusted for its `finalized` block.
    Rpc(JsonRpc),
}

/// The last finalized L2 block's hash, from the Inbox's core state at L1's
/// finalized block. The core state's last word is that hash.
pub async fn finalized_hash(l1: &L1, inbox: Address) -> eyre::Result<B256> {
    let output = match l1 {
        L1::Node(caller) => {
            match caller.call(inbox, Bytes::from(GET_CORE_STATE.to_vec()), BlockRef::Finalized).await? {
                CallOutcome::Success(output) => output,
                CallOutcome::Revert(data) => bail!("getCoreState reverted: {data}"),
            }
        }
        L1::Rpc(rpc) => {
            let data = Bytes::from(GET_CORE_STATE.to_vec());
            rpc.call::<Bytes>("eth_call", json!([{ "to": inbox, "data": data }, "finalized"]))
                .await?
                .ok_or_else(|| eyre!("no getCoreState result"))?
        }
    };
    if output.len() < 6 * 32 {
        bail!("getCoreState returned {} bytes", output.len());
    }
    Ok(B256::from_slice(&output[5 * 32..6 * 32]))
}

/// Polls the Inbox every `interval` for the L1-finalized L2 block, and, if
/// `tip` is given, follows that RPC's latest block above it. The engine's
/// safe and finalized blocks are always the L1-finalized one.
pub fn follow(l1: L1, inbox: Address, tip: Option<JsonRpc>, interval: Duration) -> watch::Receiver<Option<Heads>> {
    let (tx, rx) = watch::channel(None);
    let mut tip = tip.map(|rpc| megarpc_node_core::rpc::follow_rpc(rpc, interval));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut finalized = None;
        loop {
            tokio::select! {
                _ = tick.tick() => match finalized_hash(&l1, inbox).await {
                    Ok(hash) => finalized = Some(hash),
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "reading Taiko's L1-finalized block"),
                },
                Some(changed) = async { Some(tip.as_mut()?.changed().await) } => {
                    if changed.is_err() {
                        tip = None;
                    }
                }
            }
            if tx.is_closed() {
                return;
            }
            let Some(finalized) = finalized else { continue };
            let head = tip.as_ref().and_then(|t| t.borrow().map(|h| h.head)).unwrap_or(finalized);
            let heads = Heads { head, safe: finalized, finalized };
            tx.send_if_modified(|current| current.replace(heads) != Some(heads));
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_is_get_core_state() {
        assert_eq!(alloy_primitives::keccak256("getCoreState()")[..4], GET_CORE_STATE);
    }
}

/// Reads Taiko mainnet's L1-finalized block through public RPCs and checks
/// it is a block Taiko's own RPC knows. Needs the network:
/// `cargo test -p megarpc-chain-taiko -- --ignored`.
#[cfg(test)]
mod live {
    use super::*;

    #[tokio::test]
    #[ignore = "reads Ethereum and Taiko mainnet RPCs"]
    async fn inbox_names_a_finalized_taiko_block() {
        let l1 = L1::Rpc(JsonRpc::new(["https://ethereum-rpc.publicnode.com".to_owned()]));
        let hash = finalized_hash(&l1, inbox(167000).unwrap()).await.unwrap();
        let taiko = JsonRpc::new(["https://rpc.mainnet.taiko.xyz".to_owned()]);
        let block: serde_json::Value =
            taiko.call("eth_getBlockByHash", json!([hash, false])).await.unwrap().expect("Taiko knows the block");
        println!("L1-finalized Taiko block {} {hash}", block["number"]);
        assert_eq!(block["hash"].as_str().unwrap().parse::<B256>().unwrap(), hash);
    }
}
