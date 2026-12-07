//! State syncs for the indexer before Madhugiri. Their logs (bridge deposits: token mints and
//! POL moved through `0x1010`) are outside the block's receipts then, in Bor's separate receipt
//! for a synthetic transaction (`keccak("matic-bor-receipt-" ‖ number ‖ hash)`). The executor
//! records each pre-Madhugiri sprint start's logs in megarpc's store as it executes the block;
//! the indexer reads them back as that synthetic transaction, as Bor's RPC serves it. (reth's
//! ExEx backfill re-executes blocks the index hasn't seen, so the record is always there first.)

use std::sync::Arc;

use alloy_primitives::{Address, B256, Log, keccak256};
use alloy_rlp::{RlpDecodable, RlpEncodable};
use megarpc_store::ChainStore;
use megarpc_types::{ExecutedTx, LogEntry};

use crate::chainspec::{BorFork, PolygonChain};
use crate::executor::{StateSyncSink, StateSyncs};

/// The hash Bor gives a block's state-sync receipt before Madhugiri (`GetDerivedBorTxHash`).
pub fn bor_tx_hash(number: u64, hash: B256) -> B256 {
    let mut key = b"matic-bor-receipt-".to_vec();
    key.extend_from_slice(&number.to_be_bytes());
    key.extend_from_slice(hash.as_slice());
    keccak256(key)
}

fn key(number: u64) -> Vec<u8> {
    let mut key = b"polygon/state-sync/".to_vec();
    key.extend_from_slice(&number.to_be_bytes());
    key
}

#[derive(RlpEncodable, RlpDecodable)]
struct Recorded {
    parent_hash: B256,
    logs: Vec<Log>,
}

/// Records and reads pre-Madhugiri state syncs.
#[derive(Clone, Debug)]
pub struct SyncLogs {
    chain: Arc<PolygonChain>,
    store: Arc<ChainStore>,
}

impl SyncLogs {
    pub fn new(chain: Arc<PolygonChain>, store: Arc<ChainStore>) -> Self {
        Self { chain, store }
    }

    /// The sink the executor hands state syncs to: pre-Madhugiri sprint starts are recorded
    /// (with none, too, so a missing record shows).
    pub fn sink(&self) -> StateSyncSink {
        let this = self.clone();
        StateSyncSink::new(move |syncs: StateSyncs| {
            if !syncs.sprint_start || this.chain.is_active(BorFork::Madhugiri, syncs.block) {
                return;
            }
            let recorded = Recorded { parent_hash: syncs.parent_hash, logs: syncs.logs };
            if let Err(e) = this.store.hot().set_family_data(&key(syncs.block), &alloy_rlp::encode(&recorded)) {
                tracing::error!(block = syncs.block, error = %e, "recording the block's state syncs");
            }
        })
    }

    /// The block's state-sync logs before Madhugiri, if it starts a sprint: `None` if they
    /// aren't recorded for this block (its parent hash) or the block commits none.
    pub fn logs(&self, number: u64, parent_hash: B256) -> Option<Vec<Log>> {
        if !self.chain.is_sprint_start(number) || self.chain.is_active(BorFork::Madhugiri, number) {
            return None;
        }
        let raw = match self.store.hot().family_data(&key(number)) {
            Ok(Some(raw)) => raw,
            Ok(None) => {
                tracing::warn!(block = number, "the block's state syncs weren't recorded");
                return None;
            }
            Err(e) => {
                tracing::error!(block = number, error = %e, "reading the block's state syncs");
                return None;
            }
        };
        let recorded: Recorded = match alloy_rlp::Decodable::decode(&mut raw.as_slice()) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(block = number, error = %e, "decoding the block's state syncs");
                return None;
            }
        };
        if recorded.parent_hash != parent_hash {
            tracing::warn!(block = number, "the recorded state syncs are another block's");
            return None;
        }
        (!recorded.logs.is_empty()).then_some(recorded.logs)
    }

    /// Bor's synthetic state-sync transaction for the block, as its RPC serves it: from and to
    /// the zero address, paying nothing.
    pub fn system_tx(&self, number: u64, hash: B256, parent_hash: B256) -> Option<ExecutedTx> {
        let logs = self.logs(number, parent_hash)?;
        Some(ExecutedTx {
            hash: bor_tx_hash(number, hash),
            from: Address::ZERO,
            to: Some(Address::ZERO),
            success: true,
            logs: logs
                .into_iter()
                .map(|log| LogEntry {
                    index: 0,
                    address: log.address,
                    topics: log.topics().to_vec(),
                    data: log.data.data,
                })
                .collect(),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, U256};
    use megarpc_types::{ChainId, ExecutedBlock};

    use super::*;
    use crate::logs::{Balances, TRANSFER_LOG, transfer_log};

    /// A pre-Madhugiri sprint start's state syncs go through the executor's sink into the store,
    /// come back as Bor's synthetic transaction (its hash as Bor's RPC derives it), and the POL
    /// they move is credited; other blocks, and blocks the record isn't for, have none.
    #[test]
    fn state_syncs_are_recorded_and_indexed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            ChainStore::open(ChainId::evm(137), dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap(),
        );
        let chain = Arc::new(crate::chainspec::mainnet().unwrap());
        let syncs = SyncLogs::new(chain.clone(), store);
        let (block, parent, hash) = (50_000_320u64, B256::repeat_byte(1), B256::repeat_byte(2));
        let (pol, user) = (crate::logs::FEE_ADDRESS, Address::repeat_byte(7));
        let amount = U256::from(5);
        let deposit = transfer_log(TRANSFER_LOG, pol, user, amount, Balances::default()).unwrap();
        let mint = Log::new_unchecked(Address::repeat_byte(9), vec![B256::repeat_byte(3)], Bytes::from_static(b"x"));
        let sink = syncs.sink();
        (sink.0)(StateSyncs {
            block,
            parent_hash: parent,
            sprint_start: true,
            records: Vec::new(),
            logs: vec![mint.clone(), deposit],
        });
        (sink.0)(StateSyncs { block: block + 1, parent_hash: hash, sprint_start: false, ..Default::default() });

        let tx = syncs.system_tx(block, hash, parent).unwrap();
        assert_eq!(tx.hash, bor_tx_hash(block, hash));
        assert_eq!(tx.logs.len(), 2);
        assert_eq!(tx.logs[0].address, mint.address);
        assert!(syncs.system_tx(block, hash, B256::repeat_byte(4)).is_none(), "another block's parent");
        assert!(syncs.system_tx(block + 1, B256::ZERO, hash).is_none(), "not a sprint start");

        let attribution = crate::family::PolygonFamily::new(chain, None);
        let executed = ExecutedBlock { txs: vec![tx], ..Default::default() };
        let changes = megarpc_node_core::Family::attribution(&attribution).unwrap().system_changes(&executed);
        assert_eq!(changes.get(&user), Some(&alloy_primitives::I256::from_raw(amount)));
        assert_eq!(changes.get(&pol), Some(&-alloy_primitives::I256::from_raw(amount)));
    }
}
