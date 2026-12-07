//! HyperEVM for megarpc's indexer: Ethereum's fee rules (the priority fee to the header's
//! beneficiary, the zero address; the base fee burned; no block reward), the block's system
//! transactions (HyperCore's HYPE and token credits, outside the body) as transactions after the
//! block's own, and the state patches' balance corrections as the patched transactions' extra
//! balance changes. Both come from what the executor recorded ([`super::data`]).

use std::sync::Arc;

use alloy_consensus::{Signed, TxLegacy};
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{B256, Signature, U256};
use megarpc_index::attribution::{EthereumAttribution, FamilyAttribution};
use megarpc_node_core::Family;
use megarpc_types::{ChainId, ExecutedTx, FeeChange, LogEntry};
use reth_ethereum_primitives::{Block, EthPrimitives, Receipt};
use reth_primitives_traits::RecoveredBlock;

use super::data::BlockData;

/// A system transaction's hash, as the RPC serves it: its legacy encoding with `v = 2 × chainId +
/// 35` and `r = s = 0`.
pub fn system_tx_hash(tx: &TxLegacy) -> B256 {
    *Signed::new_unhashed(tx.clone(), Signature::new(U256::ZERO, U256::ZERO, false)).hash()
}

pub struct HyperFamily {
    chain_id: u64,
    data: BlockData,
    attribution: Arc<EthereumAttribution>,
}

impl HyperFamily {
    pub fn new(chain_id: u64, data: BlockData) -> Self {
        let attribution = EthereumAttribution { byzantium_block: 0, constantinople_block: 0, dao: None };
        Self { chain_id, data, attribution: Arc::new(attribution) }
    }

    fn outcome(&self, block: &RecoveredBlock<Block>) -> Option<crate::executor::BlockOutcome> {
        let (number, hash) = (block.header().number, block.hash());
        match self.data.outcome(number, hash) {
            Ok(outcome) => outcome,
            Err(e) => {
                tracing::error!(block = number, error = %e, "reading the block's system transactions");
                None
            }
        }
    }
}

impl Family for HyperFamily {
    type Primitives = EthPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.chain_id)
    }

    fn blob_params(&self, _timestamp: u64) -> Option<BlobParams> {
        None
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }

    fn system_txs(&self, block: &RecoveredBlock<Block>) -> Vec<ExecutedTx> {
        let Some(outcome) = self.outcome(block) else { return Vec::new() };
        outcome
            .system
            .into_iter()
            .map(|(tx, receipt)| ExecutedTx {
                hash: system_tx_hash(&tx.tx),
                from: tx.sender,
                to: tx.tx.to.to().copied(),
                value: tx.tx.value,
                success: receipt.success,
                gas_used: receipt.gas_used,
                // a system transaction pays nothing
                effective_gas_price: None,
                logs: receipt
                    .logs
                    .into_iter()
                    .map(|log| LogEntry { index: 0, address: log.address, topics: log.topics().to_vec(), data: log.data.data })
                    .collect(),
                ..Default::default()
            })
            .collect()
    }

    fn extra_fees(&self, block: &RecoveredBlock<Block>, _receipts: &[Receipt]) -> Vec<Vec<FeeChange>> {
        let Some(outcome) = self.outcome(block).filter(|o| !o.patches.is_empty()) else { return Vec::new() };
        let mut fees = vec![Vec::new(); block.body().transactions.len()];
        for patch in outcome.patches {
            if let Some(tx) = fees.get_mut(patch.tx_index) {
                tx.push(FeeChange { address: patch.address, delta: patch.delta });
            }
        }
        fees
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{TxKind, address, b256};

    use super::*;

    #[test]
    fn system_transaction_hashes_are_the_rpcs() {
        // a mainnet credit
        let tx = TxLegacy {
            chain_id: Some(999),
            nonce: 7_023,
            gas_price: 0,
            gas_limit: 30_000,
            to: TxKind::Call(address!("9a7ca0a981b9d4e3256f4adf3b91eb98de493c0d")),
            value: U256::from(100_000_000_000_000_000u64),
            input: Default::default(),
        };
        assert_eq!(system_tx_hash(&tx), b256!("4aa5cd0dfa91ed1ba21daebc56588a5fff1a193f7fe9be1e3df95d0277711913"));
    }
}
