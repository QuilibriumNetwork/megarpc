//! Decodes Celo mainnet batch data (EigenDA payloads, as files) with kona's frame, channel and
//! batch codecs (megarpc's: with Celo's CIP-64 span-batch transactions), and prints every block of
//! every complete channel as a JSON line: its number and its transactions' hashes and types, for
//! comparison with the chain.
//!
//!   cargo run --release -p megarpc-chain-celo --example batches -- <payload file>...

use std::collections::HashMap;

use alloy_primitives::keccak256;
use eyre::{bail, eyre};
use kona_protocol::{Batch, BatchReader, BlockInfo, Channel, Frame};

fn main() -> eyre::Result<()> {
    let files: Vec<String> = std::env::args().skip(1).collect();
    let cfg = megarpc_chain_celo::node::spec::rollup_config(megarpc_chain_celo::chainspec::CELO_MAINNET)?;
    let mut channels: HashMap<_, Channel> = HashMap::new();
    for file in &files {
        let payload = std::fs::read(file)?;
        if payload.first() != Some(&0) {
            bail!("{file} isn't derivation version 0 data");
        }
        let frames = Frame::parse_frames(&payload).map_err(|e| eyre!("{file}: {e:?}"))?;
        eprintln!("{file}: {} bytes, {} frames", payload.len(), frames.len());
        for frame in frames {
            let channel = channels.entry(frame.id).or_insert_with(|| Channel::new(frame.id, BlockInfo::default()));
            channel.add_frame(frame, BlockInfo::default()).map_err(|e| eyre!("{e:?}"))?;
        }
    }
    let mut blocks = 0;
    for (id, channel) in channels {
        if !channel.is_ready() {
            eprintln!("channel {id:?}: incomplete");
            continue;
        }
        let data = channel.frame_data().ok_or_else(|| eyre!("channel {id:?} has no data"))?;
        let mut reader = BatchReader::new(data.to_vec(), cfg.max_rlp_bytes_per_channel(u64::MAX) as usize, u64::MAX);
        let mut decoded = 0;
        while let Some(batch) = reader.next_batch(&cfg) {
            let (kind, elements) = match batch {
                Batch::Span(span) => ("span", span.batches),
                Batch::Single(single) => ("single", vec![single.into()]),
            };
            for element in elements {
                let number = cfg.genesis.l2.number + (element.timestamp - cfg.genesis.l2_time) / cfg.block_time;
                let txs: Vec<_> = element
                    .transactions
                    .iter()
                    .map(|tx| serde_json::json!({ "hash": keccak256(tx), "type": tx.first().filter(|b| **b <= 0x7f).copied().unwrap_or(0) }))
                    .collect();
                println!("{}", serde_json::json!({ "number": number, "batch": kind, "txs": txs }));
                blocks += 1;
                decoded += 1;
            }
        }
        eprintln!("channel {id:?}: {decoded} blocks");
    }
    if blocks == 0 {
        bail!("no complete channel");
    }
    Ok(())
}
