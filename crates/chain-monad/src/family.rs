//! Monad for megarpc's indexer: senders pay their whole gas limit (which receipts report as gas
//! used), the beneficiary gets the priority fee, and a system transaction's value is minted (the
//! staking contract creates the block reward; the system sender isn't debited).

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_consensus::Transaction as _;
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, I256, TxKind, U256};
use megarpc_index::attribution::FamilyAttribution;
use megarpc_index::native::add;
use megarpc_node_core::Family;
use megarpc_types::{ChainId, ExecutedBlock};
use reth_ethereum_primitives::{EthPrimitives, TransactionSigned};

use crate::chainspec::MonadChain;
use crate::staking::STAKING_CA;

/// The priority fees each block's beneficiary receives.
#[derive(Clone, Copy, Debug, Default)]
pub struct MonadAttribution;

impl FamilyAttribution for MonadAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        let header = &block.header;
        let base_fee = header.base_fee.unwrap_or_default();
        for tx in &block.txs {
            let Some(price) = tx.effective_gas_price else { continue };
            add(
                &mut changes,
                header.coinbase,
                I256::from_raw(price.saturating_sub(base_fee) * U256::from(tx.gas_used)),
            );
        }
        changes
    }
}

/// Whether a transaction is a system transaction: a legacy call to the staking contract with no
/// gas and no price (no user transaction can have zero gas).
pub(crate) fn is_system_tx(tx: &TransactionSigned) -> bool {
    tx.is_legacy() && tx.kind() == TxKind::Call(STAKING_CA) && tx.gas_limit() == 0 && tx.gas_price() == Some(0)
}

pub struct MonadFamily {
    chain: Arc<MonadChain>,
    attribution: Arc<MonadAttribution>,
}

impl MonadFamily {
    pub fn new(chain: Arc<MonadChain>) -> Self {
        Self { chain, attribution: Arc::new(MonadAttribution) }
    }
}

impl Family for MonadFamily {
    type Primitives = EthPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.chain.chain_id)
    }

    fn blob_params(&self, _timestamp: u64) -> Option<BlobParams> {
        None
    }

    fn mint(&self, tx: &TransactionSigned) -> Option<U256> {
        is_system_tx(tx).then(|| tx.value())
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }
}
