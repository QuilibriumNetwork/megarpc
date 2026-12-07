//! What the node keeps beside reth's database, in megarpc's store:
//!
//! - each block's inputs that its body doesn't carry: its system transactions (with their senders
//!   and recorded receipts) and its read-precompile answers. reth re-executes blocks (the trace
//!   worker, the ExEx backfill), and these come from no other place in the node;
//! - the highest read-precompile address of each block, kept as the blocks where it changes;
//! - each block's outcome beyond its receipts: its system transactions' receipts and its state
//!   patches' balance corrections, which the indexer reads.
//!
//! A block without an input row has no system transaction and no recorded call; one without an
//! outcome row had neither a system transaction nor a patch.

use std::sync::{Arc, Mutex};

use alloy_primitives::{Address, B256};
use megarpc_store::ChainStore;
use serde::{Deserialize, Serialize};

use crate::executor::{BlockOutcome, HyperBlockInput, OutcomeSink, SystemTx};
use crate::precompiles::ReadPrecompiles;
use crate::record::{ReadCalls, RecordReceipt};

fn key(kind: &str, number: u64) -> Vec<u8> {
    let mut key = format!("hyperevm/{kind}/").into_bytes();
    key.extend_from_slice(&number.to_be_bytes());
    key
}

const HIGHEST: &[u8] = b"hyperevm/highest";

#[derive(Serialize, Deserialize)]
struct StoredInput {
    hash: B256,
    system_txs: Vec<SystemTx>,
    calls: ReadCalls,
    recorded: Option<Vec<RecordReceipt>>,
}

/// From which block each highest read-precompile address applies (`None`: the default).
type HighestChanges = Vec<(u64, Option<Address>)>;

/// The node's per-block data.
#[derive(Clone)]
pub struct BlockData {
    store: Arc<ChainStore>,
    highest: Arc<Mutex<HighestChanges>>,
}

impl std::fmt::Debug for BlockData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockData").finish_non_exhaustive()
    }
}

impl BlockData {
    pub fn open(store: Arc<ChainStore>) -> Result<Self, String> {
        let highest = match store.hot().family_data(HIGHEST).map_err(|e| e.to_string())? {
            Some(raw) => serde_json::from_slice(&raw).map_err(|e| format!("the highest read precompiles: {e}"))?,
            None => Vec::new(),
        };
        Ok(Self { store, highest: Arc::new(Mutex::new(highest)) })
    }

    fn highest_at(&self, number: u64) -> Option<Address> {
        let highest = self.highest.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        highest.iter().rev().find(|(from, _)| *from <= number).and_then(|(_, a)| *a)
    }

    /// Records block `number`'s inputs before the engine executes it.
    pub fn put(
        &self,
        number: u64,
        hash: B256,
        input: &HyperBlockInput,
        calls: &ReadCalls,
        highest: Option<Address>,
    ) -> Result<(), String> {
        {
            let mut list = self.highest.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            // a re-fed block replaces what was recorded from it on
            let before = list.len();
            list.retain(|(from, _)| *from < number);
            let mut changed = list.len() != before;
            let current = list.last().and_then(|(_, a)| *a);
            if current != highest {
                list.push((number, highest));
                changed = true;
            }
            if changed {
                let raw = serde_json::to_vec(&*list).map_err(|e| e.to_string())?;
                self.store.hot().set_family_data(HIGHEST, &raw).map_err(|e| e.to_string())?;
            }
        }
        let row = key("input", number);
        if input.system_txs.is_empty() && calls.is_empty() {
            return self.store.hot().delete_family_data(&row).map_err(|e| e.to_string());
        }
        let stored =
            StoredInput { hash, system_txs: input.system_txs.clone(), calls: calls.clone(), recorded: input.recorded.clone() };
        let raw = serde_json::to_vec(&stored).map_err(|e| e.to_string())?;
        self.store.hot().set_family_data(&row, &raw).map_err(|e| e.to_string())
    }

    /// Block `number`'s (hash `hash`) inputs.
    pub fn input(&self, number: u64, hash: B256) -> Result<Arc<HyperBlockInput>, String> {
        let highest = self.highest_at(number);
        let Some(raw) = self.store.hot().family_data(&key("input", number)).map_err(|e| e.to_string())? else {
            let reads = ReadPrecompiles::new(number, Default::default(), highest);
            return Ok(Arc::new(HyperBlockInput { system_txs: Vec::new(), reads: Arc::new(reads), recorded: None }));
        };
        let stored: StoredInput =
            serde_json::from_slice(&raw).map_err(|e| format!("block {number}'s recorded inputs: {e}"))?;
        if stored.hash != hash {
            return Err(format!("block {number}'s recorded inputs are block {}'s, not {hash}'s", stored.hash));
        }
        Ok(Arc::new(HyperBlockInput {
            system_txs: stored.system_txs,
            reads: Arc::new(ReadPrecompiles::new(number, stored.calls, highest)),
            recorded: stored.recorded,
        }))
    }

    /// Where the executor hands each executed block's outcome: kept when it has any.
    pub fn sink(&self) -> OutcomeSink {
        let store = self.store.clone();
        Arc::new(move |outcome: BlockOutcome| {
            if outcome.system.is_empty() && outcome.patches.is_empty() {
                return;
            }
            let row = key("outcome", outcome.number);
            let raw = match serde_json::to_vec(&outcome) {
                Ok(raw) => raw,
                Err(e) => {
                    tracing::error!(block = outcome.number, error = %e, "encoding the block's outcome");
                    return;
                }
            };
            // re-executions (traces) produce the same outcome: write it once
            if store.hot().family_data(&row).ok().flatten().as_deref() == Some(raw.as_slice()) {
                return;
            }
            if let Err(e) = store.hot().set_family_data(&row, &raw) {
                tracing::error!(block = outcome.number, error = %e, "recording the block's outcome");
            }
        })
    }

    /// Block `number`'s (hash `hash`) outcome; `None` if it has none (or another block's is kept).
    pub fn outcome(&self, number: u64, hash: B256) -> Result<Option<BlockOutcome>, String> {
        let Some(raw) = self.store.hot().family_data(&key("outcome", number)).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let outcome: BlockOutcome =
            serde_json::from_slice(&raw).map_err(|e| format!("block {number}'s recorded outcome: {e}"))?;
        Ok((outcome.hash == hash).then_some(outcome))
    }
}

#[cfg(test)]
mod tests {
    use alloy_consensus::TxLegacy;
    use alloy_primitives::{Bytes, address};
    use megarpc_types::ChainId;

    use super::*;
    use crate::executor::{PatchDelta, SystemReceipt};
    use crate::record::CallResult;

    fn data() -> (tempfile::TempDir, BlockData) {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(ChainId::evm(999), dir.path().join("hot"), dir.path().join("cold.db"), 8).unwrap());
        (dir, BlockData::open(store).unwrap())
    }

    #[test]
    fn inputs_round_trip_and_name_their_block() {
        let (_dir, data) = data();
        let tx = TxLegacy { chain_id: Some(999), nonce: 7, gas_limit: 30_000, ..Default::default() };
        let input = HyperBlockInput {
            system_txs: vec![SystemTx { sender: crate::spec::HYPE_SYSTEM, tx }],
            reads: Default::default(),
            recorded: Some(vec![RecordReceipt {
                tx_type: alloy_consensus::TxType::Legacy,
                success: true,
                cumulative_gas_used: 21_000,
                logs: vec![],
            }]),
        };
        let spot = address!("0000000000000000000000000000000000000805");
        let calls: ReadCalls =
            [(spot, vec![((Bytes::from(vec![1u8; 32]), 62_052), CallResult::Ok { gas_used: 6_280, output: Bytes::new() })])]
                .into();
        let (number, hash) = (9_000_000, B256::repeat_byte(9));
        data.put(number, hash, &input, &calls, Some(address!("0000000000000000000000000000000000000814"))).unwrap();
        let back = data.input(number, hash).unwrap();
        assert_eq!(back.system_txs, input.system_txs);
        assert_eq!(back.recorded, input.recorded);
        assert!(back.reads.contains(&spot) && back.reads.contains(&address!("0000000000000000000000000000000000000814")));
        assert!(data.input(number, B256::repeat_byte(8)).is_err(), "another block's inputs aren't these");
        // a block with none has none, and the highest address carries on until it changes
        let empty = data.input(number + 5, B256::ZERO).unwrap();
        assert!(empty.system_txs.is_empty());
        assert!(empty.reads.contains(&address!("0000000000000000000000000000000000000814")));
        // reopened, the same
        let reopened = BlockData::open(data.store.clone()).unwrap();
        assert!(reopened.input(number + 5, B256::ZERO).unwrap().reads.contains(&address!("0000000000000000000000000000000000000814")));
    }

    #[test]
    fn outcomes_are_kept_when_they_have_anything() {
        let (_dir, data) = data();
        let sink = data.sink();
        sink(BlockOutcome { number: 1, hash: B256::repeat_byte(1), ..Default::default() });
        assert_eq!(data.outcome(1, B256::repeat_byte(1)).unwrap(), None);
        let outcome = BlockOutcome {
            number: 2,
            hash: B256::repeat_byte(2),
            parent_hash: B256::repeat_byte(1),
            system: vec![(
                SystemTx { sender: crate::spec::HYPE_SYSTEM, tx: TxLegacy::default() },
                SystemReceipt { sender: crate::spec::HYPE_SYSTEM, success: true, gas_used: 21_000, cumulative_gas_used: 21_000, logs: vec![] },
            )],
            patches: vec![PatchDelta { tx_index: 0, address: Address::repeat_byte(3), delta: alloy_primitives::I256::ONE }],
        };
        sink(outcome.clone());
        assert_eq!(data.outcome(2, B256::repeat_byte(2)).unwrap(), Some(outcome));
        assert_eq!(data.outcome(2, B256::repeat_byte(7)).unwrap(), None);
    }
}
