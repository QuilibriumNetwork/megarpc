//! What megarpc's indexer needs to know about Taiko blocks.

use std::collections::BTreeMap;
use std::sync::Arc;

use alethia_reth_node::chainspec::hardfork::TaikoHardforks;
use alethia_reth_node::chainspec::spec::TaikoChainSpec;
use alethia_reth_node::primitives::addresses::{TAIKO_GOLDEN_TOUCH_ADDRESS, get_treasury_address};
use alethia_reth_node::primitives::decode_shasta_basefee_sharing_pctg;
use alloy_consensus::Transaction;
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, I256, U256};
use megarpc_index::attribution::FamilyAttribution;
use megarpc_index::native::add;
use megarpc_node_core::{Family, TxOf};
use megarpc_types::{ChainId, ExecutedBlock};
use reth_chainspec::EthChainSpec;
use reth_ethereum_primitives::EthPrimitives;

/// The share of each transaction's base fee that a block pays its author,
/// in percent; the treasury gets the rest. Carried in the header's extra
/// data from Ontake on (as a 32-byte integer; from Shasta, as its first
/// byte); none before.
pub fn base_fee_share_pctg(spec: &TaikoChainSpec, number: u64, timestamp: u64, extra_data: &[u8]) -> u64 {
    if spec.is_shasta_active(timestamp) {
        u64::from(decode_shasta_basefee_sharing_pctg(extra_data))
    } else if spec.is_ontake_active_at_block(number) {
        U256::from_be_slice(extra_data).as_limbs()[0]
    } else {
        0
    }
}

/// Where Taiko's fees go: nothing is burned. Each transaction's tip goes
/// to the block's author, and its base fee is split between the author and
/// the treasury (the TaikoAnchor contract). The anchor transaction pays no
/// gas at all.
#[derive(Clone, Debug)]
pub struct TaikoAttribution {
    spec: Arc<TaikoChainSpec>,
    treasury: Address,
}

impl FamilyAttribution for TaikoAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        let header = &block.header;
        let base_fee = header.base_fee.unwrap_or_default();
        let pctg = base_fee_share_pctg(&self.spec, header.number, header.timestamp, &header.extra_data);
        if pctg > 100 {
            tracing::warn!(block = header.number, pctg, "base fee share over 100% mints ETH");
        }
        for tx in &block.txs {
            let Some(price) = tx.effective_gas_price else { continue };
            let gas = U256::from(tx.gas_used);
            add(&mut changes, header.coinbase, I256::from_raw(price.saturating_sub(base_fee) * gas));
            // Per transaction, with integer division, as the client does.
            let total = base_fee * gas;
            let to_author = total * U256::from(pctg) / U256::from(100);
            add(&mut changes, header.coinbase, I256::from_raw(to_author));
            add(&mut changes, self.treasury, I256::from_raw(total.saturating_sub(to_author)));
        }
        changes
    }
}

/// The Taiko family's rules for one chain spec.
pub struct TaikoFamily {
    spec: Arc<TaikoChainSpec>,
    treasury: Address,
    attribution: Arc<TaikoAttribution>,
}

impl TaikoFamily {
    pub fn new(spec: Arc<TaikoChainSpec>) -> Self {
        let treasury = get_treasury_address(spec.chain_id());
        Self { attribution: Arc::new(TaikoAttribution { spec: spec.clone(), treasury }), spec, treasury }
    }
}

impl Family for TaikoFamily {
    type Primitives = EthPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.spec.chain_id())
    }

    fn blob_params(&self, _timestamp: u64) -> Option<BlobParams> {
        // Taiko has no blob transactions.
        None
    }

    /// The anchor (the first transaction, from the golden touch account to
    /// the treasury) buys no gas.
    fn pays_gas(&self, index: usize, from: Address, tx: &TxOf<Self>) -> bool {
        !(index == 0 && from == Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS) && tx.to() == Some(self.treasury))
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }
}

#[cfg(test)]
mod tests {
    use alethia_reth_node::chainspec::TAIKO_MAINNET;
    use alloy_primitives::{B256, Bytes, hex};
    use megarpc_types::{ExecutedTx, Header};

    use super::*;

    /// Mainnet headers' extra data at each fork (from the chain).
    #[test]
    fn base_fee_share_follows_the_fork() {
        let spec = &**TAIKO_MAINNET;
        // Genesis era: a client string, and no share.
        assert_eq!(base_fee_share_pctg(spec, 1, 1716620000, b"0.18.0-dev"), 0);
        // Ontake and Pacaya: a 32-byte integer.
        let word = |v: u8| B256::with_last_byte(v);
        assert_eq!(base_fee_share_pctg(spec, 538_305, 1730000000, word(75).as_slice()), 75);
        assert_eq!(base_fee_share_pctg(spec, 1_166_001, 1740000000, word(50).as_slice()), 50);
        // Shasta: the first of seven bytes.
        assert_eq!(base_fee_share_pctg(spec, 4_990_436, 1_775_135_710, &hex!("4b000000000001")), 75);
    }

    #[test]
    fn fees_split_between_author_and_treasury() {
        let family = TaikoFamily::new(TAIKO_MAINNET.clone());
        let author = Address::repeat_byte(0xaa);
        let block = ExecutedBlock {
            header: Header {
                number: 538_305,
                timestamp: 1730000000,
                coinbase: author,
                base_fee: Some(U256::from(10)),
                extra_data: Bytes::copy_from_slice(B256::with_last_byte(75).as_slice()),
                ..Default::default()
            },
            txs: vec![ExecutedTx { effective_gas_price: Some(U256::from(12)), gas_used: 1_001, ..Default::default() }],
            ..Default::default()
        };
        let changes = family.attribution().unwrap().system_changes(&block);
        // Tip 2 per gas, and 75% of the 10,010 base fee (rounded down) to the
        // author; the rest to the treasury.
        assert_eq!(changes[&author], I256::from_raw(U256::from(2 * 1_001 + 7_507)));
        assert_eq!(changes[&family.treasury], I256::from_raw(U256::from(10_010 - 7_507)));
    }
}
