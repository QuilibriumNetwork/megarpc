//! What megarpc's indexer needs to know about Polygon blocks: where fees go (the tip to the
//! block's fee recipient, Bor's signer or configured recipient rather than the header's zero
//! coinbase; from London the base fee to the fork's burnt contract), that the state-sync
//! transaction pays no gas, the state syncs' logs before Madhugiri (outside the receipts:
//! [`crate::syncs`]), and the POL state syncs move (bridge deposits, which Bor logs as
//! `LogTransfer` from `0x1010`).

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_consensus::{BlockHeader, Header};
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, I256, U256};
use megarpc_index::attribution::FamilyAttribution;
use megarpc_index::native::add;
use megarpc_node_core::Family;
use megarpc_types::{ChainId, ExecutedBlock};
use reth_chainspec::EthereumHardfork;

use crate::chainspec::PolygonChain;
use crate::logs::{FEE_ADDRESS, TRANSFER_LOG};
use crate::primitives::{PolygonBlock, PolygonPrimitives, PolygonTxEnvelope};
use crate::syncs::SyncLogs;

/// Native POL a state sync moved: its `LogTransfer`s (from, to, amount).
fn state_sync_transfers(tx: &megarpc_types::ExecutedTx) -> impl Iterator<Item = (Address, Address, U256)> + '_ {
    tx.logs.iter().filter_map(|log| {
        if log.address != FEE_ADDRESS || log.topics.len() != 4 || log.topics[0] != TRANSFER_LOG || log.data.len() < 32 {
            return None;
        }
        let from = Address::from_word(log.topics[2]);
        let to = Address::from_word(log.topics[3]);
        Some((from, to, U256::from_be_slice(&log.data[..32])))
    })
}

/// Whether an executed transaction is a state sync's (Bor's synthetic one before Madhugiri, the
/// state-sync transaction after): from the zero address, paying no gas.
fn is_state_sync(tx: &megarpc_types::ExecutedTx) -> bool {
    tx.from == Address::ZERO && tx.effective_gas_price.is_none()
}

/// Where Polygon's fees go.
#[derive(Clone, Debug)]
pub struct PolygonAttribution {
    chain: Arc<PolygonChain>,
}

impl FamilyAttribution for PolygonAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        let header = &block.header;
        let london = self.chain.is_eth_active(EthereumHardfork::London, header.number);
        let base_fee = if london { header.base_fee.unwrap_or_default() } else { U256::ZERO };
        let burnt = self.chain.burnt_contract.at(header.number).filter(|_| london);
        for tx in &block.txs {
            if is_state_sync(tx) {
                for (from, to, amount) in state_sync_transfers(tx) {
                    add(&mut changes, from, -I256::from_raw(amount));
                    add(&mut changes, to, I256::from_raw(amount));
                }
                continue;
            }
            let Some(price) = tx.effective_gas_price else { continue };
            let gas = U256::from(tx.gas_used);
            add(&mut changes, header.coinbase, I256::from_raw(price.saturating_sub(base_fee) * gas));
            if let Some(burnt) = burnt {
                add(&mut changes, burnt, I256::from_raw(base_fee.min(price) * gas));
            }
        }
        changes
    }
}

/// The Polygon family's rules for one chain.
pub struct PolygonFamily {
    chain: Arc<PolygonChain>,
    attribution: Arc<PolygonAttribution>,
    /// The state syncs the executor recorded (none without a store).
    syncs: Option<SyncLogs>,
}

impl PolygonFamily {
    pub fn new(chain: Arc<PolygonChain>, syncs: Option<SyncLogs>) -> Self {
        Self { attribution: Arc::new(PolygonAttribution { chain: chain.clone() }), chain, syncs }
    }
}

impl Family for PolygonFamily {
    type Primitives = PolygonPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.chain.chain_id)
    }

    fn blob_params(&self, _timestamp: u64) -> Option<BlobParams> {
        None
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }

    fn fee_recipient(&self, header: &Header) -> Address {
        crate::bor::fee_recipient(header, &self.chain).unwrap_or_else(|_| header.beneficiary())
    }

    fn pays_gas(&self, _index: usize, _from: Address, tx: &PolygonTxEnvelope) -> bool {
        tx.as_state_sync().is_none()
    }

    fn system_txs(
        &self,
        block: &reth_primitives_traits::RecoveredBlock<PolygonBlock>,
    ) -> Vec<megarpc_types::ExecutedTx> {
        let header = block.header();
        self.syncs
            .as_ref()
            .and_then(|syncs| syncs.system_tx(header.number, block.hash(), header.parent_hash))
            .into_iter()
            .collect()
    }
}
