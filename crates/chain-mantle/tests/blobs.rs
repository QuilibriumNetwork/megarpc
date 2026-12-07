//! Mantle's blob format before Arsia, through kona's data source: a batcher transaction from
//! shortly before Arsia (L1 block 24,927,181), its blob as Mantle's DA indexer serves it (the beacon
//! nodes no longer keep it; the blob's KZG versioned hash is the transaction's), read in Mantle's
//! format into frames, and the frames' channel into 225 singular batches whose transactions are
//! those of Mantle's blocks 94,315,148–94,315,372 (by timestamp: Mantle's v2 genesis block is 5,413
//! seconds after its rollup config's `l2_time`, so numbers counted from it run 2,706 ahead).

use std::collections::HashMap;

use alloy_consensus::TxEnvelope;
use alloy_eips::Decodable2718;
use alloy_primitives::{Address, B256, Bytes, keccak256};
use kona_derive::test_utils::{TestBlobProvider, TestChainProvider};
use kona_derive::{DataAvailabilityProvider, EthereumDataSource, PipelineError};
use kona_protocol::{Batch, BatchReader, BlockInfo, Channel, Frame};
use serde_json::Value;

fn fixture(batch: &str, blob: &str) -> (Value, Vec<u8>) {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/blobs");
    let json: Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{batch}")).unwrap()).unwrap();
    let blob = zstd::decode_all(std::fs::File::open(format!("{dir}/{blob}")).unwrap()).unwrap();
    (json, blob)
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

#[tokio::test]
async fn a_pre_arsia_blob_reads_in_mantles_format() {
    let blocks = decode(5000, fixture("batch-24927181.json", "blob-24927181.bin.zst")).await;
    let (json, _) = fixture("batch-24927181.json", "blob-24927181.bin.zst");
    let expected: Vec<(u64, Vec<B256>)> = serde_json::from_value(json["blocks"].clone()).unwrap();
    assert_eq!(blocks.len(), 225);
    assert_eq!(blocks, expected);
}

/// Mantle Sepolia's: a batcher blob from shortly before Sepolia's Arsia (Ethereum Sepolia
/// 10,511,129), as Mantle's Sepolia DA indexer serves it.
#[tokio::test]
async fn a_pre_arsia_sepolia_blob_reads_in_mantles_format() {
    let (json, blob) = fixture("sepolia-batch-10511129.json", "sepolia-blob-10511129.bin.zst");
    let blocks = decode(5003, (json.clone(), blob)).await;
    if let Ok(path) = std::env::var("MANTLE_BLOB_DUMP") {
        std::fs::write(path, serde_json::to_string(&blocks).unwrap()).unwrap();
    }
    let expected: Vec<(u64, Vec<B256>)> = serde_json::from_value(json["blocks"].clone()).unwrap_or_default();
    assert!(!blocks.is_empty());
    assert_eq!(blocks, expected);
}

/// The blob through kona's data source on `chain_id` (Mantle's format, the indexer's blob checked
/// against the transaction's versioned hash), into frames, a channel and batches: each block's
/// timestamp and transaction hashes.
async fn decode(chain_id: u64, (json, blob): (Value, Vec<u8>)) -> Vec<(u64, Vec<B256>)> {
    let blob_hash: B256 = match json.get("blob_hash") {
        Some(h) => text(h).parse().unwrap(),
        None => text(&json["blob_hashes"][0]).parse().unwrap(),
    };
    // the indexer's blob is the transaction's
    let settings = alloy_eips::eip4844::env_settings::EnvKzgSettings::Default;
    let commitment = settings.get().blob_to_kzg_commitment(&c_kzg::Blob::new(blob.clone().try_into().unwrap())).unwrap();
    assert_eq!(alloy_eips::eip4844::kzg_to_versioned_hash(commitment.as_slice()), blob_hash);

    let raw: Bytes = text(&json["tx"]).parse().unwrap();
    let tx = TxEnvelope::decode_2718_exact(&raw).unwrap();
    let l1 = &json["l1_block"];
    let block = BlockInfo {
        hash: text(&l1["hash"]).parse().unwrap(),
        number: u64::from_str_radix(text(&l1["number"]).trim_start_matches("0x"), 16).unwrap(),
        parent_hash: text(&l1["parentHash"]).parse().unwrap(),
        timestamp: u64::from_str_radix(text(&l1["timestamp"]).trim_start_matches("0x"), 16).unwrap(),
    };
    let mut chain = TestChainProvider::default();
    chain.insert_block_with_transactions(block.number, block, vec![tx]);
    let mut blobs = TestBlobProvider::default();
    blobs.insert_blob(blob_hash, alloy_eips::eip4844::Blob::try_from(blob.as_slice()).unwrap());
    let cfg = megarpc_chain_mantle::node::spec::rollup_config(chain_id).unwrap();
    let mut source = EthereumDataSource::new_from_parts(chain, blobs, &cfg);
    let batcher: Address = text(&json["batcher"]).parse().unwrap();

    let mut items = Vec::new();
    loop {
        match source.next(&block, batcher).await {
            Ok(item) => items.push(item),
            Err(e) if e == PipelineError::Eof.temp() => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(!items.is_empty());
    let mut channels: HashMap<_, Channel> = HashMap::new();
    let mut frame_count = 0;
    for item in &items {
        assert_eq!(item.first(), Some(&0), "each item is derivation version 0 data");
        for frame in Frame::parse_frames(item).unwrap() {
            frame_count += 1;
            channels.entry(frame.id).or_insert_with(|| Channel::new(frame.id, BlockInfo::default())).add_frame(frame, BlockInfo::default()).unwrap();
        }
    }
    let mut blocks = Vec::new();
    for channel in channels.values().filter(|c| c.is_ready()) {
        let data = channel.frame_data().unwrap();
        let mut reader = BatchReader::new(data.to_vec(), cfg.max_rlp_bytes_per_channel(u64::MAX) as usize, u64::MAX);
        while let Some(batch) = reader.next_batch(&cfg) {
            let elements = match batch {
                Batch::Span(span) => span.batches,
                Batch::Single(single) => vec![single.into()],
            };
            for element in elements {
                let txs: Vec<B256> = element.transactions.iter().map(keccak256).collect();
                blocks.push((element.timestamp, txs));
            }
        }
    }
    assert!(channels.values().all(|c| c.is_ready()), "every channel completes in the transaction");
    assert_eq!(items.len(), frame_count);
    blocks
}
