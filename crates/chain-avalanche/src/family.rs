//! What megarpc's indexer needs to know about C-Chain blocks: every fee, base fee included, goes
//! to the coinbase (the blackhole address); from Helicon a block's transactions paid the gas
//! clock's base fee, not the header's ([`crate::clocks`]); and a block's atomic transactions move
//! AVAX in and out of C-Chain accounts after its transactions, shown as system transactions (one
//! per atomic transaction, named by its id) whose balance changes are their AVAX debits and
//! credits.

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, I256, U256};
use megarpc_index::attribution::FamilyAttribution;
use megarpc_index::native::add;
use megarpc_node_core::Family;
use megarpc_types::{ChainId, ExecutedBlock, ExecutedTx, FeeChange};
use reth_primitives_traits::RecoveredBlock;

use crate::chainspec::{AvalancheChain, Fork};
use crate::clocks::GasClocks;
use crate::executor::atomic_txs;
use crate::gastime;
use crate::header::AvalancheHeader;
use crate::primitives::{AvalancheBlock, AvalanchePrimitives};

/// Where the C-Chain's fees go: all of them to the block's coinbase.
#[derive(Clone, Debug, Default)]
pub struct AvalancheAttribution;

impl FamilyAttribution for AvalancheAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        for tx in &block.txs {
            if let Some(price) = tx.effective_gas_price {
                add(&mut changes, block.header.coinbase, I256::from_raw(price * U256::from(tx.gas_used)));
            }
        }
        changes
    }
}

/// The C-Chain family's rules for one network.
pub struct AvalancheFamily {
    chain: Arc<AvalancheChain>,
    clocks: Option<Arc<dyn GasClocks>>,
}

impl AvalancheFamily {
    pub fn new(chain: Arc<AvalancheChain>, clocks: Option<Arc<dyn GasClocks>>) -> Self {
        Self { chain, clocks }
    }
}

impl Family for AvalancheFamily {
    type Primitives = AvalanchePrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.chain.chain_id)
    }

    fn blob_params(&self, _timestamp: u64) -> Option<BlobParams> {
        None
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(Arc::new(AvalancheAttribution))
    }

    /// From Helicon, the parent's executed gas time's price at the block's time.
    fn base_fee(&self, header: &AvalancheHeader) -> Option<u64> {
        if !self.chain.is_active(Fork::Helicon, header.inner.timestamp) {
            return header.inner.base_fee_per_gas;
        }
        let parent = self.clocks.as_ref()?.get(header.inner.number.checked_sub(1)?)?;
        if parent.hash != header.inner.parent_hash {
            return None;
        }
        let mut clock = parent.gas_time;
        let (unix, nanos) = gastime::block_time(header);
        clock.before_block(unix, nanos);
        Some(clock.price())
    }

    /// The block's atomic transactions: each moves AVAX (its debits and credits, in wei).
    fn system_txs(&self, block: &RecoveredBlock<AvalancheBlock>) -> Vec<ExecutedTx> {
        let header = block.header();
        let txs = match atomic_txs(&self.chain, header.inner.timestamp, &header.ext_data) {
            Ok(txs) => txs,
            Err(e) => {
                tracing::error!(block = header.inner.number, error = %e, "the block's ext data doesn't parse");
                return Vec::new();
            }
        };
        let avax = self.chain.avax_asset_id;
        txs.iter()
            .filter_map(|tx| {
                let op = tx.op(avax).ok()?;
                let mut extra_fees = Vec::new();
                for (address, (_, amount)) in &op.burn {
                    extra_fees.push(FeeChange { address: *address, delta: -I256::from_raw(*amount) });
                }
                for (address, amount) in &op.mint {
                    extra_fees.push(FeeChange { address: *address, delta: I256::from_raw(*amount) });
                }
                let from = op.burn.keys().next().or_else(|| op.mint.keys().next()).copied().unwrap_or(Address::ZERO);
                Some(ExecutedTx { hash: tx.id, from, to: None, success: true, extra_fees, ..Default::default() })
            })
            .collect()
    }
}
