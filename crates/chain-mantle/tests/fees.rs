//! The indexer's Mantle fees for real Arsia blocks (mainnet's 103,946,148, Mantle Sepolia's
//! 47,247,380) against the chains' receipts: each transaction's L1 fee as the RPC reports it, and its
//! operator fee from the receipt's scalars and gas.

use alloy_consensus::transaction::SignerRecoverable;
use alloy_primitives::{I256, U256};
use megarpc_chain_mantle::family::mantle_extra_fees;
use megarpc_chain_mantle::tx::MantleTxEnvelope;
use op_revm::constants::{L1_FEE_RECIPIENT, OPERATOR_FEE_RECIPIENT};
use reth_primitives_traits::RecoveredBlock;

fn u(value: &serde_json::Value) -> U256 {
    value.as_str().map(|s| U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()).unwrap_or_default()
}

#[test]
fn arsia_fees_match_the_receipts() {
    check(5000, include_str!("fixtures/arsia-103946148.json"), 16);
}

#[test]
fn mantle_sepolias_arsia_fees_match_the_receipts() {
    check(5003, include_str!("fixtures/sepolia-arsia-47247380.json"), 1);
}

fn check(chain_id: u64, fixture: &str, expected: usize) {
    let fixture: serde_json::Value = serde_json::from_str(fixture).unwrap();
    let rpc: alloy_rpc_types_eth::Block<op_alloy_rpc_types::Transaction<MantleTxEnvelope>> =
        serde_json::from_value(fixture["block"].clone()).unwrap();
    let block: alloy_consensus::Block<MantleTxEnvelope> =
        rpc.map_transactions(|tx| tx.inner.inner.into_inner()).into_consensus();
    let senders = block.body.transactions.iter().map(|tx| tx.recover_signer().unwrap()).collect();
    let block = RecoveredBlock::new_unhashed(block, senders);
    let rpc_receipts = fixture["receipts"].as_array().unwrap();
    let receipts: Vec<alloy_consensus::Receipt> = rpc_receipts
        .iter()
        .map(|r| alloy_consensus::Receipt {
            status: (u(&r["status"]) == U256::from(1)).into(),
            cumulative_gas_used: u(&r["cumulativeGasUsed"]).to(),
            logs: vec![],
        })
        .collect();
    let ratio = u(&fixture["tokenRatio"]);
    let fees = mantle_extra_fees(chain_id, &block, &receipts, ratio, || Ok(ratio)).unwrap();
    assert_eq!(fees.len(), receipts.len());
    let mut checked = 0;
    for (index, (moves, receipt)) in fees.iter().zip(rpc_receipts).enumerate() {
        if receipt["type"] == "0x7e" {
            assert!(moves.is_empty());
            continue;
        }
        let to = |vault| moves.iter().find(|m| m.address == vault).map_or(I256::ZERO, |m| m.delta);
        assert_eq!(to(L1_FEE_RECIPIENT), I256::from_raw(u(&receipt["l1Fee"])), "tx {index}'s L1 fee");
        assert_eq!(u(&receipt["tokenRatio"]), ratio);
        let operator_fee = u(&receipt["gasUsed"]) * u(&receipt["operatorFeeScalar"]) * U256::from(100)
            + u(&receipt["operatorFeeConstant"]);
        assert_eq!(to(OPERATOR_FEE_RECIPIENT), I256::from_raw(operator_fee), "tx {index}'s operator fee");
        checked += 1;
    }
    assert_eq!(checked, expected);
}
