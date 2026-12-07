//! What megarpc's indexer needs to know about Gnosis blocks.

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
use reth_evm::{BlockExecutorFactory, ConfigureEvm};

use crate::evm::{GnosisEvmConfig, block_rewards};
use crate::{GnosisChainSpec, GnosisPrimitives};

/// Where Gnosis's fees go. The block reward contract's mints come from
/// [`Family::system_credits`]; withdrawals pay GNO, not xDAI.
#[derive(Clone, Debug)]
pub struct GnosisAttribution {
    spec: Arc<GnosisChainSpec>,
}

impl FamilyAttribution for GnosisAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        let header = &block.header;
        let base_fee = header.base_fee.unwrap_or_default();
        let collector = self.spec.fee_collector(header.number);
        let blob_fees_collected = self.spec.blob_fees_collected(header.timestamp);
        for tx in &block.txs {
            let Some(price) = tx.effective_gas_price else { continue };
            let gas = U256::from(tx.gas_used);
            // The tip goes to the block's author; before London, the whole
            // price did.
            add(&mut changes, header.coinbase, I256::from_raw(price.saturating_sub(base_fee) * gas));
            if let Some(collector) = collector {
                // A service transaction's zero price pays the collector nothing.
                let mut collected = base_fee.min(price) * gas;
                if blob_fees_collected && let Some(blob_price) = tx.blob_gas_price {
                    collected += blob_price * U256::from(tx.blob_gas_used);
                }
                add(&mut changes, collector, I256::from_raw(collected));
            }
        }
        changes
    }
}

/// The Gnosis family's rules for one chain spec.
pub struct GnosisFamily {
    spec: Arc<GnosisChainSpec>,
    attribution: Arc<GnosisAttribution>,
    evm_config: GnosisEvmConfig,
}

impl GnosisFamily {
    pub fn new(spec: Arc<GnosisChainSpec>) -> Self {
        Self {
            attribution: Arc::new(GnosisAttribution { spec: spec.clone() }),
            evm_config: GnosisEvmConfig::new(spec.clone()),
            spec,
        }
    }
}

impl Family for GnosisFamily {
    type Primitives = GnosisPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.spec.chain_id())
    }

    fn blob_params(&self, timestamp: u64) -> Option<BlobParams> {
        EthChainSpec::blob_params_at_timestamp(&*self.spec, timestamp)
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }

    fn system_credits(
        &self,
        header: &HeaderOf<Self>,
        state: &mut dyn DynDatabase,
    ) -> Result<Vec<SystemCredit>, String> {
        let Some(contract) = self.spec.block_reward_contract(header.number()) else { return Ok(Vec::new()) };
        // The call runs in an EVM of its own over the block's state, whose
        // writes are dropped with it.
        let Ok(env) = self.evm_config.evm_env(header);
        let mut evm = self.evm_config.block_executor_factory().evm_with_env(state, env);
        let (credits, _) = block_rewards(&mut evm, contract, header.beneficiary()).map_err(|e| e.to_string())?;
        Ok(credits
            .into_iter()
            .filter(|(_, amount)| *amount > 0)
            .map(|(address, amount)| SystemCredit { address, amount: U256::from(amount) })
            .collect())
    }
}
