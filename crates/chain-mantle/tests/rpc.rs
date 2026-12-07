//! Mantle's RPC blocks decode as megarpc's Mantle transactions, with their hashes.

use alloy_consensus::transaction::TxHashRef;
use alloy_rpc_types_eth::Block;
use op_alloy_rpc_types::Transaction;
use megarpc_chain_mantle::tx::MantleTxEnvelope;

#[test]
fn a_skadi_block_decodes() {
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/block-84074740.json")).unwrap();
    for tx in json["transactions"].as_array().unwrap() {
        let decoded: Transaction<MantleTxEnvelope> =
            serde_json::from_value(tx.clone()).unwrap_or_else(|e| panic!("{e}: {tx}"));
        assert_eq!(format!("{:?}", decoded.inner.inner.tx_hash()), tx["hash"].as_str().unwrap());
    }
    let block: Block<Transaction<MantleTxEnvelope>> = serde_json::from_value(json).unwrap();
    assert_eq!(block.transactions.len(), 6);
}
