//! Arbitrum for megarpc's indexer. ArbOS moves ETH outside the EVM's calls: deposits mint it,
//! the sender's gas is burned and re-minted to the network fee, infrastructure and L1 pricer
//! accounts, retryables escrow and refund it, withdrawals burn it. The executor records each
//! movement it makes outside a frame (the ledger); a deposit's mint and value are counted as
//! the indexer counts an OP deposit's; a withdrawal's burn (inside ArbSys) is read from its
//! `L2ToL1Tx` log, which goes if its frame is rolled back.

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, I256, U256};
use alloy_sol_types::SolEvent;
use megarpc_index::attribution::FamilyAttribution;
use megarpc_index::native::add;
use megarpc_node_core::Family;
use megarpc_types::{ChainId, ExecutedBlock};

use crate::evm::precompiles::contracts::ArbSys;
use crate::executor::LedgerSink;
use crate::precompiles::ARB_SYS;
use crate::primitives::ArbPrimitives;
use crate::tx::ArbTxEnvelope;

#[derive(Clone, Debug)]
pub struct ArbAttribution {
    ledger: LedgerSink,
}

impl FamilyAttribution for ArbAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        let header = &block.header;
        match self.ledger.get(header.number, header.hash) {
            Some(ledger) => {
                for moves in ledger {
                    for m in moves {
                        let amount = I256::from_raw(m.amount);
                        if let Some(from) = m.from {
                            add(&mut changes, from, -amount);
                        }
                        if let Some(to) = m.to {
                            add(&mut changes, to, amount);
                        }
                    }
                }
            }
            None => tracing::debug!(block = header.number, "no ArbOS ledger for the block"),
        }
        // Withdrawals burn what was sent to ArbSys.
        for tx in block.txs.iter().filter(|tx| tx.success) {
            for log in &tx.logs {
                if log.address == ARB_SYS
                    && log.topics.first() == Some(&ArbSys::L2ToL1Tx::SIGNATURE_HASH)
                    && let Ok(event) = ArbSys::L2ToL1Tx::decode_raw_log(log.topics.iter().copied(), &log.data)
                {
                    add(&mut changes, ARB_SYS, -I256::from_raw(event.callvalue));
                }
            }
        }
        changes
    }
}

pub struct ArbFamily {
    chain_id: u64,
    attribution: Arc<ArbAttribution>,
}

impl ArbFamily {
    pub fn new(chain_id: u64, ledger: LedgerSink) -> Self {
        Self { chain_id, attribution: Arc::new(ArbAttribution { ledger }) }
    }
}

impl Family for ArbFamily {
    type Primitives = ArbPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.chain_id)
    }

    fn blob_params(&self, _timestamp: u64) -> Option<BlobParams> {
        None
    }

    /// A deposit mints its value to its sender, which then sends it on.
    fn mint(&self, tx: &ArbTxEnvelope) -> Option<U256> {
        match tx {
            ArbTxEnvelope::Deposit(deposit) if !deposit.value.is_zero() => Some(deposit.value),
            _ => None,
        }
    }

    /// The ledger records every transaction's gas: its purchase, refund, tip and fees.
    fn pays_gas(&self, _index: usize, _from: Address, _tx: &ArbTxEnvelope) -> bool {
        false
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }
}
