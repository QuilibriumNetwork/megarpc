//! What megarpc's indexer needs to know about Celo's blocks: OP's ([`megarpc_chain_op::OpFamily`]),
//! with Celo's fees and token duality.
//!
//! - A transaction paying in CELO pays its tip to the block's coinbase and its base fee to the
//!   FeeHandler (not OP's base fee vault), and its L1 data fee and operator fee to OP's vaults.
//! - A CIP-64 transaction paying in a fee currency moves no native currency for its gas: the
//!   currency's debit and credit are Transfer events in its receipt, which the indexer reads as
//!   any ERC-20's.
//! - CELO's ERC-20 is CELO itself: it moves native balance through the transfer precompile,
//!   which no call frame carries as value. Each Transfer event the CELO token emits is that move,
//!   from its `from` to its `to`, and stands in the transaction's native changes.
//! - Deposits mint their `mint` to their sender and buy no gas, as on OP.

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_consensus::TxReceipt;
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, I256, U256, b256};
use celo_alloy_consensus::CeloTxEnvelope;
use megarpc_index::attribution::FamilyAttribution;
use megarpc_index::native::add;
use megarpc_node_core::{BlockOf, Family, ReceiptOf, TxOf};
use megarpc_types::{ChainId, ExecutedBlock, FeeChange};
use reth_chainspec::EthChainSpec;
use reth_optimism_chainspec::OpChainSpec;
use reth_primitives_traits::RecoveredBlock;

use crate::chainspec::CeloAddresses;
use crate::node::CeloPrimitives;

/// ERC-20's `Transfer(address,address,uint256)`.
const TRANSFER: alloy_primitives::B256 =
    b256!("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");

/// Whether a transaction pays its gas in a fee currency (a CIP-64 transaction naming one).
pub fn pays_in_currency(tx: &CeloTxEnvelope) -> bool {
    matches!(tx, CeloTxEnvelope::Cip64(signed) if signed.tx().fee_currency.is_some())
}

/// Where a Celo transaction's native gas fee goes: its tip to the block's coinbase, its base fee
/// to the FeeHandler. Nothing is burned.
#[derive(Clone, Debug)]
pub struct CeloAttribution {
    fee_handler: Address,
}

impl FamilyAttribution for CeloAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        let header = &block.header;
        let base_fee = header.base_fee.unwrap_or_default();
        for tx in &block.txs {
            let Some(price) = tx.effective_gas_price else { continue };
            let gas = U256::from(tx.gas_used);
            add(&mut changes, header.coinbase, I256::from_raw(price.saturating_sub(base_fee) * gas));
            add(&mut changes, self.fee_handler, I256::from_raw(base_fee * gas));
        }
        changes
    }
}

/// The native moves a transaction's CELO Transfer events record (token duality).
pub fn celo_moves(celo_token: Address, receipt: &impl TxReceipt<Log = alloy_primitives::Log>) -> Vec<FeeChange> {
    let mut moves = Vec::new();
    for log in receipt.logs() {
        let topics = log.topics();
        if log.address != celo_token || topics.len() != 3 || topics[0] != TRANSFER || log.data.data.len() != 32 {
            continue;
        }
        let value = U256::from_be_slice(&log.data.data);
        if value.is_zero() {
            continue;
        }
        let from = Address::from_word(topics[1]);
        let to = Address::from_word(topics[2]);
        if from == to {
            continue;
        }
        moves.push(FeeChange { address: from, delta: -I256::from_raw(value) });
        moves.push(FeeChange { address: to, delta: I256::from_raw(value) });
    }
    moves
}

/// The Celo family's rules for one chain spec.
pub struct CeloFamily {
    spec: Arc<OpChainSpec>,
    addresses: CeloAddresses,
    attribution: Arc<CeloAttribution>,
}

impl CeloFamily {
    pub fn new(spec: Arc<OpChainSpec>, addresses: CeloAddresses) -> Self {
        Self { spec, addresses, attribution: Arc::new(CeloAttribution { fee_handler: addresses.fee_handler }) }
    }
}

impl Family for CeloFamily {
    type Primitives = CeloPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.spec.chain().id())
    }

    fn blob_params(&self, _timestamp: u64) -> Option<BlobParams> {
        // (OP's: no blob transactions)
        None
    }

    fn mint(&self, tx: &TxOf<Self>) -> Option<U256> {
        tx.as_deposit().and_then(|deposit| (deposit.mint > 0).then(|| U256::from(deposit.mint)))
    }

    /// Deposits buy no gas; a fee-currency transaction buys it in its currency.
    fn pays_gas(&self, _index: usize, _from: Address, tx: &TxOf<Self>) -> bool {
        !tx.is_deposit() && !pays_in_currency(tx)
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }

    /// OP's L1 data fee and operator fee for transactions paying in CELO, and every transaction's
    /// CELO Transfer events as native moves.
    fn extra_fees(&self, block: &RecoveredBlock<BlockOf<Self>>, receipts: &[ReceiptOf<Self>]) -> Vec<Vec<FeeChange>> {
        let mut fees = megarpc_chain_op::op_extra_fees(&self.spec, block, receipts);
        fees.resize_with(receipts.len(), Vec::new);
        for ((fee, tx), receipt) in fees.iter_mut().zip(block.body().transactions.iter()).zip(receipts) {
            if pays_in_currency(tx) {
                fee.clear();
            }
            fee.extend(celo_moves(self.addresses.celo_token, receipt));
        }
        if fees.iter().all(Vec::is_empty) {
            return Vec::new();
        }
        fees
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, Log, LogData, address};

    use super::*;
    use crate::node::CeloReceipt;

    const CELO: Address = address!("0x471ece3750da237f93b8e339c536989b8978a438");

    fn transfer(token: Address, from: Address, to: Address, value: u64) -> Log {
        Log {
            address: token,
            data: LogData::new_unchecked(
                vec![TRANSFER, from.into_word(), to.into_word()],
                Bytes::from(U256::from(value).to_be_bytes::<32>().to_vec()),
            ),
        }
    }

    #[test]
    fn celo_transfers_are_native_moves() {
        let (a, b) = (address!("0x00000000000000000000000000000000000000a1"), address!("0x00000000000000000000000000000000000000b2"));
        let other = address!("0x765de816845861e75a25fca122bb6898b8b1282a");
        let receipt = CeloReceipt::Eip1559(alloy_consensus::Receipt {
            status: true.into(),
            cumulative_gas_used: 21_000,
            logs: vec![transfer(CELO, a, b, 5), transfer(other, a, b, 7), transfer(CELO, b, b, 9), transfer(CELO, a, b, 0)],
        });
        let moves = celo_moves(CELO, &receipt);
        assert_eq!(
            moves,
            vec![
                FeeChange { address: a, delta: -I256::from_raw(U256::from(5)) },
                FeeChange { address: b, delta: I256::from_raw(U256::from(5)) },
            ]
        );
    }
}
