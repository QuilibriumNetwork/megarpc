//! Mantle's history before its node's anchor (see [`megarpc_node_core::legacy`]): every block from
//! block 0 through the anchor, from archive RPCs, each checked against its header's hash and
//! roots, and indexed as imported history.
//!
//! - Mantle v1 (blocks 1 to 61,171,945): an OVM chain as OP's was before Bedrock, whose blocks hold
//!   legacy transactions only (an L1 message is an unsigned one, named by its encoding's hash), and
//!   whose MNT balances lived in the legacy MNT contract at `0xDeadDeAd…0000`: its `Transfer`s
//!   (the bridge's mints and burns) are native moves, as OVM_ETH's were on OP. Node-core's
//!   standard rules check these ([`megarpc_node_core::legacy::standard_rpc_block`]).
//! - Mantle v2 (Bedrock's rules from its migration block, 61,171,946, on): Mantle's transactions
//!   (OP's kinds with Mantle's deposit, [`crate::tx`]) and OP's receipts, whose deposit receipts
//!   leave the receipts root without their nonce (Mantle never activates Canyon's encoding). A
//!   deposit mints its MNT to its sender, and its BVM_ETH mint logs only `Mint`, read as a
//!   `Transfer` from zero ([`crate::family::map_bvm_eth_mint`]); v1's BVM_ETH minted through the
//!   bridge with a `Transfer` beside its `Mint`, which stays as it is.
//!
//! The legacy MNT contract logs nothing after the migration, so its `Transfer`s mean native moves
//! throughout.

use alloy_consensus::proofs::ordered_trie_root_with_encoder;
use alloy_consensus::transaction::{SignerRecoverable, TxHashRef};
use alloy_consensus::{Eip658Value, Receipt, Transaction};
use alloy_eips::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, Log, U256, address, b256};
use eyre::{Result, WrapErr, ensure, eyre};
use megarpc_node_core::legacy::{
    CheckedBlock, LegacyBlocks, LegacyChain, ReceiptEncoding, UnsignedTxHash, standard_rpc_block,
};
use megarpc_types::{ChainId, ExecutedBlock, ExecutedTx, Header, LogEntry};
use op_alloy::consensus::{OpDepositReceipt, OpDepositReceiptWithBloom, OpReceiptEnvelope, OpTransaction};
use serde::Deserialize;
use serde_json::Value;

use crate::executor::{MANTLE_MAINNET, MANTLE_SEPOLIA};
use crate::family::map_bvm_eth_mint;
use crate::tx::MantleTxEnvelope;

/// Mantle mainnet's block 0.
pub const MAINNET_GENESIS_HASH: B256 = b256!("0x0a0eb32c4b024b28da5bf83356f7987c1b0612bbfbc9156186c59c834bfcd013");
/// The first block by Bedrock's rules (Mantle's migration to v2: an empty block).
pub const MAINNET_V2_BLOCK: u64 = 61_171_946;
/// The legacy MNT contract, which kept v1's MNT balances.
pub const LEGACY_MNT: Address = address!("0xDeadDeAddeAddEAddeadDEaDDEAdDeaDDeAD0000");

/// Mantle Sepolia's block 0.
pub const SEPOLIA_GENESIS_HASH: B256 = b256!("0x5144ce54f2452b16a2ad4a5817e662f3a1599fdd790abde631e693114610d81f");
/// Mantle Sepolia's first block by Bedrock's rules (its v2 genesis, an empty block).
pub const SEPOLIA_V2_BLOCK: u64 = 325_709;

/// A Mantle chain's first v2 block (mainnet's for an unknown chain).
pub const fn v2_start(chain_id: u64) -> u64 {
    match chain_id {
        MANTLE_SEPOLIA => SEPOLIA_V2_BLOCK,
        _ => MAINNET_V2_BLOCK,
    }
}

/// Mantle mainnet's history before an anchor block (its number, hash, parent and time): through
/// the anchor itself, whose transactions the anchor's state holds.
pub fn mainnet_history(anchor: u64, anchor_hash: B256, anchor_parent: B256, anchor_timestamp: u64) -> LegacyChain {
    history(MANTLE_MAINNET, anchor, anchor_hash, anchor_parent, anchor_timestamp)
}

/// Mantle mainnet's or Mantle Sepolia's history before an anchor block (both have v1 blocks before
/// their v2 genesis, MNT's legacy contract logging the native transfers).
pub fn history(chain_id: u64, anchor: u64, anchor_hash: B256, anchor_parent: B256, anchor_timestamp: u64) -> LegacyChain {
    LegacyChain {
        chain_id: ChainId::evm(chain_id),
        genesis_hash: if chain_id == MANTLE_SEPOLIA { SEPOLIA_GENESIS_HASH } else { MAINNET_GENESIS_HASH },
        first_state: anchor,
        first_state_hash: anchor_hash,
        first_state_parent: anchor_parent,
        first_state_timestamp: anchor_timestamp,
        native_token_logs: vec![LEGACY_MNT],
        unsigned_tx_hash: UnsignedTxHash::Encoding,
        receipts: ReceiptEncoding::Standard,
        freezer: None,
        blocks: Some(std::sync::Arc::new(MantleHistory)),
        first_state_in_history: true,
    }
}

/// Mantle's rules for its history's blocks.
#[derive(Clone, Copy, Debug, Default)]
pub struct MantleHistory;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcReceipt {
    transaction_hash: B256,
    status: Option<alloy_primitives::U64>,
    cumulative_gas_used: alloy_primitives::U64,
    gas_used: Option<alloy_primitives::U64>,
    effective_gas_price: Option<U256>,
    contract_address: Option<Address>,
    logs: Vec<alloy_rpc_types_eth::Log>,
}

impl LegacyBlocks for MantleHistory {
    fn rpc_block(&self, chain_id: ChainId, block: &Value, receipts: &[Value]) -> Result<CheckedBlock> {
        let number = block
            .get("number")
            .and_then(Value::as_str)
            .and_then(|n| u64::from_str_radix(n.trim_start_matches("0x"), 16).ok())
            .ok_or_else(|| eyre!("a block without its number"))?;
        let evm_id = chain_id.eip155().unwrap_or(MANTLE_MAINNET);
        if number < v2_start(evm_id) {
            return standard_rpc_block(chain_id, block, receipts, UnsignedTxHash::Encoding, ReceiptEncoding::Standard);
        }
        v2_block(chain_id, number, block, receipts)
    }
}

/// A Mantle v2 block, checked by Mantle's rules.
fn v2_block(chain_id: ChainId, number: u64, block: &Value, receipts: &[Value]) -> Result<CheckedBlock> {
    let rpc: alloy_rpc_types_eth::Block<op_alloy_rpc_types::Transaction<MantleTxEnvelope>> =
        serde_json::from_value(block.clone()).wrap_err_with(|| format!("block {number}"))?;
    let header = rpc.header.inner.clone();
    let hash = header.hash_slow();
    ensure!(hash == rpc.header.hash, "block {number}'s header hashes to {hash}, not to its hash {}", rpc.header.hash);
    let alloy_rpc_types_eth::BlockTransactions::Full(txs) = rpc.transactions else {
        return Err(eyre!("block {number} came without its transactions"));
    };
    let txs: Vec<MantleTxEnvelope> = txs.into_iter().map(|tx| tx.inner.inner.into_inner()).collect();
    let root = ordered_trie_root_with_encoder(&txs, |tx, buf| tx.encode_2718(buf));
    ensure!(
        root == header.transactions_root,
        "block {number}'s transactions hash to {root}, not to its root {}",
        header.transactions_root
    );

    ensure!(receipts.len() == txs.len(), "block {number} has {} transactions but {} receipts", txs.len(), receipts.len());
    let receipts: Vec<RpcReceipt> = receipts
        .iter()
        .map(|r| serde_json::from_value(r.clone()))
        .collect::<Result<_, _>>()
        .wrap_err_with(|| format!("block {number}'s receipts"))?;
    let envelopes = txs.iter().zip(&receipts).map(|(tx, receipt)| receipt_envelope(tx, receipt)).collect::<Vec<_>>();
    let root = ordered_trie_root_with_encoder(&envelopes, |r, buf| r.encode_2718(buf));
    ensure!(root == header.receipts_root, "block {number}'s receipts hash to {root}, not to its root {}", header.receipts_root);

    let mut log_index = 0u32;
    let mut executed = Vec::with_capacity(txs.len());
    for (index, (tx, receipt)) in txs.iter().zip(&receipts).enumerate() {
        let tx_hash = *tx.tx_hash();
        ensure!(receipt.transaction_hash == tx_hash, "block {number}'s receipts are out of order");
        let from = tx.recover_signer().map_err(|e| eyre!("block {number}'s transaction {tx_hash}: {e}"))?;
        let deposit = OpTransaction::as_deposit(tx);
        let logs = receipt
            .logs
            .iter()
            .map(|log| {
                let mut entry = LogEntry {
                    index: log_index,
                    address: log.address(),
                    topics: log.topics().to_vec(),
                    data: log.data().data.clone(),
                };
                map_bvm_eth_mint(&mut entry);
                log_index += 1;
                entry
            })
            .collect();
        executed.push(ExecutedTx {
            hash: tx_hash,
            index: index as u32,
            from,
            to: tx.to(),
            created: receipt.contract_address,
            value: tx.value(),
            success: receipt.status.is_none_or(|s| !s.is_zero()),
            mint: deposit.and_then(|d| (!d.mint.is_zero()).then_some(d.mint)),
            gas_used: receipt.gas_used.map_or(0, |g| g.to()),
            effective_gas_price: if deposit.is_some() { None } else { receipt.effective_gas_price },
            blob_gas_used: 0,
            blob_gas_price: None,
            logs,
            extra_fees: Vec::new(),
        });
    }
    let block = ExecutedBlock {
        chain_id,
        header: Header {
            number,
            hash,
            parent_hash: header.parent_hash,
            timestamp: header.timestamp,
            coinbase: header.beneficiary,
            base_fee: header.base_fee_per_gas.map(U256::from),
            difficulty: header.difficulty,
            extra_data: Bytes::from(header.extra_data.to_vec()),
        },
        txs: executed,
        ..ExecutedBlock::default()
    };
    Ok(CheckedBlock { hash, parent_hash: header.parent_hash, block })
}

/// A v2 receipt as the receipts root holds it: OP's, a deposit's without its nonce or version.
fn receipt_envelope(tx: &MantleTxEnvelope, receipt: &RpcReceipt) -> OpReceiptEnvelope {
    let logs: Vec<Log> = receipt.logs.iter().map(|log| log.inner.clone()).collect();
    let inner = Receipt {
        status: Eip658Value::Eip658(receipt.status.is_none_or(|s| !s.is_zero())),
        cumulative_gas_used: receipt.cumulative_gas_used.to(),
        logs,
    };
    match tx {
        MantleTxEnvelope::Deposit(_) => OpReceiptEnvelope::Deposit(OpDepositReceiptWithBloom::from(OpDepositReceipt {
            inner,
            deposit_nonce: None,
            deposit_receipt_version: None,
        })),
        MantleTxEnvelope::Legacy(_) => OpReceiptEnvelope::Legacy(inner.with_bloom()),
        MantleTxEnvelope::Eip2930(_) => OpReceiptEnvelope::Eip2930(inner.with_bloom()),
        MantleTxEnvelope::Eip1559(_) => OpReceiptEnvelope::Eip1559(inner.with_bloom()),
        MantleTxEnvelope::Eip7702(_) => OpReceiptEnvelope::Eip7702(inner.with_bloom()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evm::bvm_eth::{BVM_ETH, TRANSFER_TOPIC};

    fn fixture(number: u64) -> Value {
        let path = format!("{}/tests/fixtures/history/{number}.json.zst", env!("CARGO_MANIFEST_DIR"));
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        serde_json::from_slice(&zstd::decode_all(&bytes[..]).unwrap()).unwrap()
    }

    fn checked(number: u64) -> CheckedBlock {
        let json = fixture(number);
        let receipts = json["receipts"].as_array().cloned().unwrap_or_default();
        MantleHistory
            .rpc_block(ChainId::evm(MANTLE_MAINNET), &json["block"], &receipts)
            .unwrap_or_else(|e| panic!("block {number}: {e:#}"))
    }

    /// Blocks from both eras check against their headers: v1's (its genesis, an L1 message, a
    /// bridged BVM_ETH mint, an MNT burn, its last block) and v2's (the migration block, its first
    /// deposits, a busy block, a deposit with BVM_ETH, the block before Skadi).
    #[test]
    fn mantle_history_checks() {
        let genesis = checked(0);
        assert_eq!(genesis.hash, MAINNET_GENESIS_HASH);
        for number in [1, 1_000_333, 30_000_186, 61_171_945, 61_171_946, 61_171_947, 70_000_000, 85_008_807, 84_073_843] {
            let block = checked(number);
            assert_eq!(block.block.header.number, number);
        }
        let last_v1 = checked(61_171_945);
        assert_eq!(checked(MAINNET_V2_BLOCK).parent_hash, last_v1.hash);
    }

    /// Mantle Sepolia's history: its genesis, a v1 block with a bridged deposit, its last v1 block,
    /// its v2 genesis (325,709, empty) and the first v2 block, under Sepolia's chain id and boundary.
    #[test]
    fn mantle_sepolia_history_checks() {
        let checked = |number: u64| {
            let path = format!("{}/tests/fixtures/history/sepolia-{number}.json.zst", env!("CARGO_MANIFEST_DIR"));
            let json: Value = serde_json::from_slice(&zstd::decode_all(&std::fs::read(&path).unwrap()[..]).unwrap()).unwrap();
            let receipts = json["receipts"].as_array().cloned().unwrap_or_default();
            MantleHistory
                .rpc_block(ChainId::evm(MANTLE_SEPOLIA), &json["block"], &receipts)
                .unwrap_or_else(|e| panic!("Sepolia block {number}: {e:#}"))
        };
        assert_eq!(checked(0).hash, SEPOLIA_GENESIS_HASH);
        for number in [1, 325_708, 325_709, 325_710] {
            assert_eq!(checked(number).block.header.number, number);
        }
        assert_eq!(checked(SEPOLIA_V2_BLOCK).parent_hash, checked(SEPOLIA_V2_BLOCK - 1).hash);
        assert_eq!(v2_start(MANTLE_SEPOLIA), 325_709);
        let chain = history(MANTLE_SEPOLIA, 30_000_000, B256::ZERO, B256::ZERO, 0);
        assert_eq!((chain.chain_id, chain.genesis_hash), (ChainId::evm(MANTLE_SEPOLIA), SEPOLIA_GENESIS_HASH));
    }

    /// A v2 deposit's BVM_ETH mint reads as a Transfer from zero; v1's bridged mint keeps its own
    /// Transfer and its Mint, unread.
    #[test]
    fn bvm_eth_mints_by_era() {
        let v2 = checked(85_008_807);
        let mints: Vec<_> = v2
            .block
            .txs
            .iter()
            .flat_map(|tx| &tx.logs)
            .filter(|l| l.address == BVM_ETH && l.topics[0] == TRANSFER_TOPIC && l.topics[1] == B256::ZERO)
            .collect();
        assert_eq!(mints.len(), 1, "the deposit's BVM_ETH mint");
        let v1 = checked(1_000_333);
        let topics: Vec<B256> = v1.block.txs.iter().flat_map(|tx| &tx.logs).filter(|l| l.address == BVM_ETH).map(|l| l.topics[0]).collect();
        assert_eq!(topics.len(), 2);
        assert_eq!(topics[0], TRANSFER_TOPIC);
        assert_eq!(topics[1], crate::evm::bvm_eth::MINT_TOPIC);
    }
}
