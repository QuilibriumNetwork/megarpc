//! What changed in ArbOS's state between two blocks (an upgrade's migration, say): the raw slots at
//! the first offsets of the root, of subspaces 0–10 and of their first nested subspaces, and the
//! chain owners set (its size, members and index), read from an archive RPC.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example arbos_diff -- <archive-rpc> <before> <after>

use alloy_primitives::{Address, B256};
use eyre::{Result, bail};
use futures::StreamExt;
use megarpc_chain_arbitrum::arbos::{ARBOS_STATE, Space};
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde_json::json;

async fn read(rpc: &JsonRpc, slots: &[(String, B256)], block: u64) -> Result<Vec<B256>> {
    let at = format!("{block:#x}");
    let values: Vec<Result<Option<B256>>> = futures::stream::iter(
        slots.iter().map(|(_, slot)| call::<B256>(rpc, "eth_getStorageAt", json!([ARBOS_STATE, slot, at]))),
    )
    .buffered(16)
    .collect()
    .await;
    values.into_iter().map(|v| Ok(v?.unwrap_or_default())).collect()
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [url, before, after] = args.as_slice() else { bail!("usage: arbos_diff <archive-rpc> <before> <after>") };
    let (rpc, before, after): (_, u64, u64) = (JsonRpc::new([url.clone()]), before.parse()?, after.parse()?);
    let root = Space::root();
    let mut slots: Vec<(String, B256)> = (0..16).map(|o| (format!("root[{o}]"), root.offset(o))).collect();
    for id in 0u8..=10 {
        let space = root.sub(&[id]);
        slots.extend((0..24).map(|o| (format!("root/{id}[{o}]"), space.offset(o))));
        for nested in 0u8..3 {
            let inner = space.sub(&[nested]);
            slots.extend((0..8).map(|o| (format!("root/{id}/{nested}[{o}]"), inner.offset(o))));
        }
    }
    let (old, new) = (read(&rpc, &slots, before).await?, read(&rpc, &slots, after).await?);
    for (((name, slot), a), b) in slots.iter().zip(&old).zip(&new) {
        if a != b {
            println!("{name} ({slot}): {a} -> {b}");
        }
    }
    // Extra addresses' index entries in the chain owners set, from the command line.
    let extra: Vec<Address> =
        std::env::var("OWNERS").unwrap_or_default().split(',').filter_map(|a| a.parse().ok()).collect();
    for address in &extra {
        let slot = root.sub(&[4]).sub(&[0]).slot(address.into_word());
        let entry = [("index".to_string(), slot)];
        let (a, b) = (read(&rpc, &entry, before).await?[0], read(&rpc, &entry, after).await?[0]);
        println!("owners index of {address} ({slot}): {a} -> {b}");
    }
    // The chain owners set (subspace 4): size at 0, members from 1, index by address in sub 0.
    let owners = root.sub(&[4]);
    for block in [before, after] {
        let size = read(&rpc, &[("size".into(), owners.offset(0))], block).await?[0];
        let n = u64::try_from(alloy_primitives::U256::from_be_bytes(size.0)).unwrap_or(0).min(64);
        let members: Vec<(String, B256)> = (1..=n + 2).map(|i| (format!("member {i}"), owners.offset(i))).collect();
        let values = read(&rpc, &members, block).await?;
        println!("block {block}: chain owners size {n}");
        let by_address = owners.sub(&[0]);
        for ((name, _), value) in members.iter().zip(&values) {
            let address = Address::from_word(*value);
            let index = read(&rpc, &[("index".into(), by_address.slot(address.into_word()))], block).await?[0];
            println!("  {name}: {address} (index {})", alloy_primitives::U256::from_be_bytes(index.0));
        }
    }
    Ok(())
}
