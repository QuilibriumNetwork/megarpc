//! megarpc's Bittensor chain end to end: the node, the follower into a holdings store, and the
//! holdings read back. Once the store follows the chain, for the accounts the latest finalized
//! block's activity names, prints one JSON line each: the block, what the store holds for the
//! account, and the raw state it was read from (`System::Account`, and
//! `StakeInfoRuntimeApi_get_stake_info_for_coldkey`'s answer), to compare with another node's.
//!
//! ```sh
//! cargo run --release -p megarpc-chain-bittensor --example follow -- <finney|testnet> <datadir> [--port <p>] [--secs <n>] [--rounds <n>]
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use eyre::eyre;
use megarpc_chain_bittensor::follow::{activity, decode_events};
use megarpc_chain_bittensor::node::tap::{Tap, storage_key};
use megarpc_store::HoldingsStore;
use megarpc_types::{AccountId, ChainId};
use parity_scale_codec::Encode;
use sc_client_api::StorageProvider;
use sp_api::ProvideRuntimeApi;
use sp_core::H256;
use subtensor_custom_rpc_runtime_api::StakeInfoRuntimeApi;

fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || eyre!("usage: follow <finney|testnet> <datadir> [--port <p>] [--secs <n>] [--rounds <n>]");
    let [network, datadir, rest @ ..] = &args[..] else { return Err(usage()) };
    let chain_id = match network.as_str() {
        "finney" => ChainId::BITTENSOR,
        "testnet" => ChainId::BITTENSOR_TESTNET,
        _ => return Err(usage()),
    };
    let flag = |name: &str| rest.iter().position(|a| a == name).and_then(|i| rest.get(i + 1));
    let secs: u64 = flag("--secs").map_or(Ok(1800), |s| s.parse())?;
    let port: u16 = flag("--port").map_or(Ok(30333), |s| s.parse())?;
    let rounds: u32 = flag("--rounds").map_or(Ok(3), |s| s.parse())?;
    let config = megarpc_config::Config::parse(&format!(
        "chains:\n  - chain_id: \"{}\"\n    enabled: true\n    bittensor: {{ sync: warp, out_peers: 16 }}\n    execution:\n      datadir: {datadir}/node\n      p2p_port: {port}\n",
        chain_id.caip2()
    ))?;
    let chain = &config.chains[0];
    let store = Arc::new(HoldingsStore::open(
        std::path::Path::new(datadir).join("holdings"),
        chain_id,
        64,
        chain.activity_window(),
    )?);
    let launched = megarpc_chain_bittensor::launch(chain, store.clone(), None)?;
    let started = Instant::now();
    let mut seen = None;
    let mut done = 0;
    while started.elapsed() < Duration::from_secs(secs) && done < rounds {
        std::thread::sleep(Duration::from_secs(5));
        let health = launched.backend.health();
        let head = store.sync_state()?;
        eprintln!(
            "{:>5}s  node {:?}  store at {}  healthy={} {}",
            started.elapsed().as_secs(),
            launched.node_status(),
            head.as_ref().map_or("-".to_owned(), |h| h.last_block.to_string()),
            health.healthy,
            health.detail
        );
        let (Some(head), true) = (head, health.healthy) else { continue };
        if seen == Some(head.last_block) {
            continue;
        }
        let Some(node) = launched.node_handles() else { continue };
        let at = H256(head.last_hash.0);
        let Some(events) = node.client.storage(at, &sp_storage::StorageKey(storage_key("System", "Events")))? else {
            continue;
        };
        let events = decode_events(&events.0)?;
        let Some(block) = Tap::read(&node.client, at, false) else { continue };
        // Accounts extrinsics touched (signers, recipients, stakers), not pallets' own (`modl…`).
        let mut accounts: Vec<Vec<u8>> = activity(&events, &block)
            .into_iter()
            .map(|a| a.account.as_bytes().to_vec())
            .filter(|a| !a.starts_with(b"modl"))
            .collect();
        accounts.sort();
        accounts.dedup();
        if accounts.is_empty() {
            continue;
        }
        seen = Some(head.last_block);
        done += 1;
        for raw in accounts.iter().take(16) {
            let who = sp_runtime::AccountId32::new(<[u8; 32]>::try_from(raw.as_slice())?);
            let key = [storage_key("System", "Account"), sp_core::blake2_128(raw).to_vec(), raw.clone()].concat();
            let account_raw =
                node.client.storage(at, &sp_storage::StorageKey(key.clone()))?.map(|d| d.0).unwrap_or_default();
            let stake_raw = node.client.runtime_api().get_stake_info_for_coldkey(at, who)?.encode();
            let holdings: Vec<String> = store
                .holdings(&AccountId::new(raw.clone()))?
                .iter()
                .map(|h| format!("{} {}", megarpc_ids::format_asset(chain_id, &h.asset), h.amount))
                .collect();
            println!(
                "{}",
                serde_json::json!({
                    "block": head.last_block,
                    "hash": format!("0x{}", hex::encode(at.0)),
                    "account": format!("0x{}", hex::encode(raw)),
                    "account_key": format!("0x{}", hex::encode(&key)),
                    "account_raw": format!("0x{}", hex::encode(&account_raw)),
                    "stake_raw": format!("0x{}", hex::encode(&stake_raw)),
                    "holdings": holdings,
                })
            );
        }
    }
    launched.shutdown();
    Ok(())
}
