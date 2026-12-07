//! The node's pieces on real Mantle blocks: transactions round-trip through the database's
//! encoding, blocks through the engine's payloads, and the executor's receipts (deposit nonces
//! and all) pass the node's post-execution check.

use alloy_consensus::transaction::{SignerRecoverable, TxHashRef};
use alloy_consensus::{BlockHeader, Eip658Value, Receipt};
use alloy_primitives::U256;
use megarpc_chain_mantle::node::consensus::MantleConsensus;
use megarpc_chain_mantle::node::engine::MantleEngineTypes;
use megarpc_chain_mantle::node::{MantleBlock, MantlePrimitives, OpReceipt};
use megarpc_chain_mantle::tx::MantleTxEnvelope;
use op_alloy::consensus::OpDepositReceipt;
use reth_codecs::Compact;
use reth_consensus::FullConsensus;
use reth_execution_types::BlockExecutionResult;
use reth_node_api::PayloadTypes;
use reth_primitives_traits::{RecoveredBlock, SealedBlock, SealedHeader};

fn u(value: &serde_json::Value) -> U256 {
    value.as_str().map(|s| U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()).unwrap_or_default()
}

/// A fixture's block, and its receipts as the executor builds them (deposits with their nonces).
fn fixture(json: &str) -> (MantleBlock, Vec<OpReceipt>) {
    let fixture: serde_json::Value = serde_json::from_str(json).unwrap();
    let (block, receipts) = match fixture.get("block") {
        Some(block) => (block.clone(), fixture["receipts"].as_array().cloned().unwrap_or_default()),
        None => (fixture.clone(), vec![]),
    };
    let rpc: alloy_rpc_types_eth::Block<op_alloy_rpc_types::Transaction<MantleTxEnvelope>> =
        serde_json::from_value(block).unwrap();
    let block: MantleBlock = rpc.map_transactions(|tx| tx.inner.inner.into_inner()).into_consensus();
    let receipts = receipts
        .iter()
        .map(|r| {
            let logs = serde_json::from_value::<Vec<alloy_rpc_types_eth::Log>>(r["logs"].clone())
                .unwrap()
                .into_iter()
                .map(|l| l.inner)
                .collect();
            let inner = Receipt {
                status: Eip658Value::Eip658(u(&r["status"]) == U256::from(1)),
                cumulative_gas_used: u(&r["cumulativeGasUsed"]).to(),
                logs,
            };
            match r["type"].as_str().unwrap() {
                "0x7e" => OpReceipt::Deposit(OpDepositReceipt {
                    inner,
                    deposit_nonce: r.get("depositNonce").map(|n| u(n).to()),
                    deposit_receipt_version: None,
                }),
                "0x0" => OpReceipt::Legacy(inner),
                "0x1" => OpReceipt::Eip2930(inner),
                "0x2" => OpReceipt::Eip1559(inner),
                "0x4" => OpReceipt::Eip7702(inner),
                other => panic!("receipt type {other}"),
            }
        })
        .collect();
    (block, receipts)
}

const SKADI: &str = include_str!("fixtures/block-84074740.json");
const ARSIA: &str = include_str!("fixtures/arsia-103946148.json");

/// An Everest-era block (80,000,000: before Skadi, no withdrawals or beacon root), from its replay
/// fixture.
fn everest() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/replay/5000-80000000.json.zst");
    String::from_utf8(zstd::decode_all(std::fs::File::open(path).unwrap()).unwrap()).unwrap()
}

#[test]
fn transactions_round_trip_through_the_database() {
    let everest = everest();
    for json in [SKADI, ARSIA, everest.as_str()] {
        let (block, _) = fixture(json);
        for tx in &block.body.transactions {
            let mut buf = Vec::new();
            let len = tx.to_compact(&mut buf);
            let (back, rest) = MantleTxEnvelope::from_compact(&buf, len);
            assert!(rest.is_empty());
            assert_eq!(&back, tx);
            assert_eq!(back.tx_hash(), tx.tx_hash());
        }
    }
}

#[test]
fn blocks_round_trip_through_payloads() {
    let everest = everest();
    for json in [SKADI, ARSIA, everest.as_str()] {
        let (block, _) = fixture(json);
        let sealed = SealedBlock::seal_slow(block);
        let hash = sealed.hash();
        let parent = SealedHeader::seal_slow(alloy_consensus::Header {
            number: sealed.number() - 1,
            timestamp: sealed.timestamp() - 2,
            ..Default::default()
        });
        let spec = megarpc_chain_mantle::node::spec::mainnet_spec(parent);
        let payload = <MantleEngineTypes as PayloadTypes>::block_to_payload(sealed, None);
        let back = reth_optimism_payload_builder::validator::ensure_well_formed_payload::<_, MantleTxEnvelope>(
            spec, payload.0,
        )
        .unwrap();
        assert_eq!(back.hash(), hash);
    }
}

#[test]
fn executed_receipts_pass_the_post_execution_check() {
    {
        let (block, receipts) = fixture(ARSIA);
        assert!(receipts.iter().any(|r| matches!(r, OpReceipt::Deposit(d) if d.deposit_nonce.is_some())));
        let parent = SealedHeader::seal_slow(alloy_consensus::Header {
            number: block.header.number - 1,
            timestamp: block.header.timestamp - 2,
            ..Default::default()
        });
        let consensus = MantleConsensus::new(megarpc_chain_mantle::node::spec::mainnet_spec(parent));
        let senders = block.body.transactions.iter().map(|tx| tx.recover_signer().unwrap()).collect();
        let gas_used = block.header.gas_used;
        let blob_gas_used = block.header.blob_gas_used.unwrap_or_default();
        let block = RecoveredBlock::new_unhashed(block, senders);
        let result = BlockExecutionResult { receipts, requests: Default::default(), gas_used, blob_gas_used };
        <MantleConsensus as FullConsensus<MantlePrimitives>>::validate_block_post_execution(
            &consensus, &block, &result, None, None,
        )
        .unwrap();
        // a receipt that differs fails it
        let mut wrong = result.clone();
        if let OpReceipt::Eip1559(r) = &mut wrong.receipts[1] {
            r.cumulative_gas_used += 1;
        }
        assert!(
            <MantleConsensus as FullConsensus<MantlePrimitives>>::validate_block_post_execution(
                &consensus, &block, &wrong, None, None,
            )
            .is_err()
        );
    }
}

/// Before Skadi: the header (no withdrawals root, beacon root or blob gas) and body pass the
/// pre-execution checks, and the executed receipts (deposit nonces kept out of the root) the
/// post-execution one.
#[test]
fn an_everest_era_block_passes_the_checks() {
    use reth_consensus::{Consensus, HeaderValidator};
    let (block, receipts) = fixture(&everest());
    assert!(block.header.withdrawals_root.is_none() && block.header.parent_beacon_block_root.is_none());
    let parent = SealedHeader::seal_slow(alloy_consensus::Header {
        number: block.header.number - 1,
        timestamp: block.header.timestamp - 2,
        ..Default::default()
    });
    let consensus = MantleConsensus::new(megarpc_chain_mantle::node::spec::mainnet_spec(parent));
    let sealed = SealedBlock::seal_slow(block.clone());
    consensus.validate_header(sealed.sealed_header()).unwrap();
    <MantleConsensus as Consensus<MantleBlock>>::validate_block_pre_execution(&consensus, &sealed).unwrap();
    let senders = block.body.transactions.iter().map(|tx| tx.recover_signer().unwrap()).collect();
    let gas_used = block.header.gas_used;
    let block = RecoveredBlock::new_unhashed(block, senders);
    let result = BlockExecutionResult { receipts, requests: Default::default(), gas_used, blob_gas_used: 0 };
    <MantleConsensus as FullConsensus<MantlePrimitives>>::validate_block_post_execution(&consensus, &block, &result, None, None)
        .unwrap();
}
