//! What megarpc's indexer needs to know about BSC blocks: every transaction's fee (its whole
//! price, blobs' included) goes to the system address `0xff…fe` as it runs; after the
//! transactions, Parlia moves that balance to the block's validator ([`Family::system_credits`]
//! reads it from the state the transactions left), and the system transactions then send the
//! validator's share on to the system contracts, as ordinary transfers.

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_consensus::BlockHeader;
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, I256, U256};
use evm2::evm::DynDatabase;
use megarpc_index::attribution::FamilyAttribution;
use megarpc_index::native::add;
use megarpc_node_core::{Family, HeaderOf};
use megarpc_types::{ChainId, ExecutedBlock, SystemCredit};
use reth_chainspec::EthChainSpec;

use crate::primitives::{BscBlock, BscPrimitives};
use crate::spec::BscChainSpec;
use crate::system_contracts::{SYSTEM_ADDRESS, is_system_transaction};

/// Where BSC's fees go: to the system address, then (the credit [`BscFamily`] reads) to the
/// validator.
#[derive(Clone, Debug, Default)]
pub struct BscAttribution;

impl FamilyAttribution for BscAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        for tx in &block.txs {
            let Some(price) = tx.effective_gas_price else { continue };
            let mut fee = price * U256::from(tx.gas_used);
            if let Some(blob_price) = tx.blob_gas_price {
                fee += blob_price * U256::from(tx.blob_gas_used);
            }
            add(&mut changes, SYSTEM_ADDRESS, I256::from_raw(fee));
        }
        // What Parlia moved from the system address to the validator.
        for credit in &block.system_credits {
            add(&mut changes, SYSTEM_ADDRESS, -I256::from_raw(credit.amount));
        }
        changes
    }
}

/// The BSC family's rules for one chain.
pub struct BscFamily {
    spec: Arc<BscChainSpec>,
    attribution: Arc<BscAttribution>,
}

impl BscFamily {
    pub fn new(spec: Arc<BscChainSpec>) -> Self {
        Self { spec, attribution: Arc::new(BscAttribution) }
    }
}

impl Family for BscFamily {
    type Primitives = BscPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.spec.bsc.chain_id)
    }

    fn blob_params(&self, timestamp: u64) -> Option<BlobParams> {
        EthChainSpec::blob_params_at_timestamp(&*self.spec, timestamp)
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }

    /// The system address's balance after the users' transactions, which Parlia credits to the
    /// validator before the system transactions.
    fn system_credits(&self, header: &HeaderOf<Self>, state: &mut dyn DynDatabase) -> Result<Vec<SystemCredit>, String> {
        let balance = state.get_account(&SYSTEM_ADDRESS).map_err(|e| e.to_string())?.map(|a| a.balance).unwrap_or_default();
        Ok((!balance.is_zero())
            .then(|| SystemCredit { address: header.beneficiary(), amount: balance })
            .into_iter()
            .collect())
    }

    /// The system transactions run after the users' (and after the fees move), so their
    /// internal transfers are traced with the block's end: they're the first's.
    fn deferred_tx(&self, block: &reth_primitives_traits::RecoveredBlock<BscBlock>) -> Option<usize> {
        let coinbase = block.header().beneficiary();
        block.transactions_recovered().position(|tx| {
            use alloy_consensus::Transaction;
            is_system_transaction(tx.signer(), coinbase, tx.to(), tx.effective_gas_price(Some(0)))
        })
    }
}
