//! Mantle's attributes as kona derives them, against the chain: a Skadi-era block that starts an
//! epoch with a user deposit (85,008,807: Bedrock's L1 info, Mantle's version-1 deposit, Skadi's
//! withdrawals list and parent beacon root), and Arsia's activation block (94,355,444: Bedrock's L1
//! info and Arsia's seven upgrade deposits), and a block soon after Arsia (94,356,001: Arsia's L1
//! info, whose blob base fee follows Prague's schedule although its L1 origin, 24,933,921, is past
//! Osaka and the BPO forks; the two schedules give fees ~e^25 apart there). The parent's system
//! config is read from its L1 info deposit; the L1 origin's header and receipts are the chain's (logs other than the portal's and
//! the system config's left empty: they only hold their index, which deposits' source hashes use).

use alloy_consensus::{Eip658Value, Header, Receipt};
use alloy_eips::BlockNumHash;
use alloy_primitives::{Address, B256, Log, LogData, U256, keccak256};
use kona_derive::test_utils::{TestChainProvider, TestL2ChainProvider};
use kona_derive::{AttributesBuilder, StatefulAttributesBuilder};
use kona_genesis::SystemConfig;
use kona_protocol::{BlockInfo, L2BlockInfo};
use serde_json::Value;
use std::sync::Arc;

fn hex_u64(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn parse<T: std::str::FromStr>(v: &Value) -> T
where
    T::Err: std::fmt::Debug,
{
    v.as_str().unwrap().parse().unwrap()
}

async fn check(number: &str) {
    let all: Value = serde_json::from_str(include_str!("fixtures/attributes.json")).unwrap();
    let f = &all[number];
    let chain = f.get("chain").and_then(serde_json::Value::as_u64).unwrap_or(5000);
    let cfg = Arc::new(megarpc_chain_mantle::node::spec::rollup_config(chain).unwrap());
    let l1_cfg = Arc::new(megarpc_chain_mantle::node::spec::l1_config(chain).unwrap());

    let rpc_header: alloy_rpc_types_eth::Header = serde_json::from_value(f["l1_header"].clone()).unwrap();
    let header: Header = rpc_header.inner;
    let l1_hash: B256 = parse(&f["l1_header"]["hash"]);
    assert_eq!(header.hash_slow(), l1_hash);
    let mut chain = TestChainProvider::default();
    chain.insert_header(l1_hash, header.clone());
    if let Some(receipts) = f.get("l1_receipts") {
        let receipts = receipts
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Receipt {
                status: Eip658Value::Eip658(hex_u64(&r["status"]) == 1),
                cumulative_gas_used: hex_u64(&r["cumulativeGasUsed"]),
                logs: r["logs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|l| Log {
                        address: parse(&l["address"]),
                        data: LogData::new_unchecked(
                            l["topics"].as_array().unwrap().iter().map(parse).collect(),
                            parse(&l["data"]),
                        ),
                    })
                    .collect(),
            })
            .collect();
        chain.insert_receipts(l1_hash, receipts);
    }

    let p = &f["parent"];
    let parent_hash: B256 = parse(&p["hash"]);
    let (system_config, l1_origin, seq_num) = match p.get("l1_info") {
        // Arsia's L1 info (Jovian's layout behind Arsia's selector)
        Some(info) => {
            let info: alloy_primitives::Bytes = parse(info);
            let u = |range: std::ops::Range<usize>| {
                info[range].iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
            };
            // Ecotone's versioned scalar: version 1, the blob base fee scalar, the base fee scalar
            let mut scalar = [0u8; 32];
            scalar[0] = 1;
            scalar[24..28].copy_from_slice(&info[8..12]);
            scalar[28..32].copy_from_slice(&info[4..8]);
            let config = SystemConfig {
                batcher_address: Address::from_slice(&info[144..164]),
                scalar: U256::from_be_bytes(scalar),
                gas_limit: hex_u64(&p["gasLimit"]),
                base_fee_scalar: Some(u(4..8)),
                blob_base_fee_scalar: Some(u(8..12)),
                operator_fee_scalar: Some(u(164..168) as u32),
                operator_fee_constant: Some(u(168..176)),
                da_footprint_gas_scalar: Some(u(176..178) as u16),
                ..Default::default()
            };
            (config, BlockNumHash { number: u(28..36), hash: B256::from_slice(&info[100..132]) }, u(12..20))
        }
        None => {
            let batcher_hash: B256 = parse(&p["batcher_hash"]);
            let config = SystemConfig {
                batcher_address: Address::from_word(batcher_hash),
                overhead: parse::<U256>(&p["overhead"]),
                scalar: parse::<U256>(&p["scalar"]),
                gas_limit: hex_u64(&p["gasLimit"]),
                ..Default::default()
            };
            let origin = BlockNumHash { number: p["l1_number"].as_u64().unwrap(), hash: parse(&p["l1_hash"]) };
            (config, origin, p["seq"].as_u64().unwrap())
        }
    };
    let mut l2 = TestL2ChainProvider::default();
    l2.system_configs.insert(parent_hash, system_config);
    let parent = L2BlockInfo {
        block_info: BlockInfo {
            hash: parent_hash,
            number: p["number"].as_u64().unwrap(),
            parent_hash: parse(&p["parentHash"]),
            timestamp: hex_u64(&p["timestamp"]),
        },
        l1_origin,
        seq_num,
    };
    let epoch = if f["seq"].as_u64() == Some(0) {
        BlockNumHash { number: header.number, hash: l1_hash }
    } else {
        parent.l1_origin
    };
    let mut builder = StatefulAttributesBuilder::new(cfg, l1_cfg, l2, chain, None);
    let attributes = builder.prepare_payload_attributes(parent, epoch).await.unwrap();

    let ours: Vec<B256> = attributes.transactions.unwrap().iter().map(keccak256).collect();
    let chains: Vec<B256> = f["l2"]["deposits"].as_array().unwrap().iter().map(parse).collect();
    assert_eq!(ours, chains, "block {number}'s deposits");
    assert_eq!(attributes.gas_limit, Some(hex_u64(&f["l2"]["gasLimit"])));
    assert_eq!(attributes.payload_attributes.timestamp, hex_u64(&f["l2"]["timestamp"]));
    // the withdrawals list and the parent beacon root from Skadi on, none before
    let chain_id = f.get("chain").and_then(serde_json::Value::as_u64).unwrap_or(5000);
    let skadi = kona_protocol::mantle::is_skadi_active(chain_id, attributes.payload_attributes.timestamp);
    assert_eq!(attributes.payload_attributes.withdrawals, skadi.then(Vec::new));
    assert_eq!(attributes.payload_attributes.parent_beacon_block_root, header.parent_beacon_block_root.filter(|_| skadi));
    assert_eq!(attributes.no_tx_pool, Some(true));
}

#[tokio::test]
async fn a_skadi_era_epoch_start_with_a_deposit() {
    check("85008807").await;
}

#[tokio::test]
async fn arsias_activation_block() {
    check("94355444").await;
}

#[tokio::test]
async fn arsias_l1_info_keeps_pragues_blob_schedule() {
    check("94356001").await;
}

/// Mantle Sepolia: a Skadi-era epoch start with a user deposit (30,008,845).
#[tokio::test]
async fn sepolia_skadi_era_epoch_start_with_a_deposit() {
    check("5003:30008845").await;
}

/// Mantle Sepolia's Arsia activation block (36,438,664: an epoch start; Bedrock's L1 info and
/// Arsia's seven upgrade deposits).
#[tokio::test]
async fn sepolias_arsia_activation_block() {
    check("5003:36438664").await;
}

/// Mantle Sepolia after Arsia (36,439,265): Arsia's L1 info with Ethereum Sepolia's own blob
/// schedule, which op-node doesn't pin (it pins Ethereum mainnet's alone).
#[tokio::test]
async fn sepolias_arsia_l1_info_keeps_sepolias_blob_schedule() {
    check("5003:36439265").await;
}

/// Skadi's activation blocks (mainnet 84,073,844, Mantle Sepolia 25,552,264): Bedrock's L1 info,
/// Skadi's two upgrade deposits, the withdrawals list and parent beacon root from Skadi on.
#[tokio::test]
async fn skadis_activation_blocks() {
    check("84073844").await;
    check("5003:25552264").await;
}

/// Before Skadi, in Everest's era: an epoch start with a user deposit (79,005,021), with neither
/// the withdrawals list nor the parent beacon root.
#[tokio::test]
async fn an_everest_era_epoch_start_with_a_deposit() {
    check("79005021").await;
}
