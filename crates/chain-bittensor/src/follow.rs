//! The follower: each finalized block of the node's chain into the holdings store, in order,
//! with what its events did as recent activity. Only finalized blocks are applied (GRANDPA's
//! finality is a few blocks behind the tip), so the store never reorganizes.
//!
//! A block's data was taken as the node imported it ([`crate::node::tap`]), or is read from the
//! node for blocks imported before this process started. The store starts at genesis after a
//! full sync's first blocks, or at the block warp sync reached, once it is done.
//!
//! Activity, from each block's events as the runtime megarpc is built with decodes them:
//! - TAO: `Balances` transfers, deposits, withdrawals (fees and stake among them), mints, burns,
//!   slashes, dust, repatriated reserves, suspensions and restorations;
//! - alpha (`alpha:<netuid>/<hotkey>`, the coldkey's): stake added and removed, alpha recycled and
//!   burned, auto-staked incentive. Moves, transfers and swaps of stake are left out: their
//!   events state amounts in TAO, not the alpha that moved.
//!
//! With the EVM indexed ([`crate::evm`]), each block's EVM data goes to the EVM's index first,
//! then the block to the holdings store: a restart between the two finds the EVM's store a block
//! ahead and gives it the block again, which its index knows (a store behind is caught up from
//! the node, while it keeps the blocks' state).
//!
//! Events of the initialization and finalization phases (epochs, emissions) aren't any
//! extrinsic's: their activity is the block's own (its hash, transaction index `u32::MAX`).
//! A block whose events don't decode (a runtime newer than megarpc's) is applied without its
//! activity, and the follower says so.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use alloy_primitives::{B256, U256};
use frame_system::{EventRecord, Phase};
use megarpc_index::{HoldingsPipeline, IndexError};
use megarpc_types::{AccountId, Activity, AssetId, HoldingsBlock, HoldingsEvent};
use node_subtensor_runtime::RuntimeEvent;
use parity_scale_codec::Decode;
use sc_client_api::HeaderBackend;
use sp_core::H256;

use crate::evm::{EvmIndex, executed_block};
use crate::node::tap::{Imported, Tap};
use crate::node::{Handles, Sync};

/// Blocks applied per step at most.
pub const STEP_BLOCKS: u32 = 500;

#[derive(Debug, thiserror::Error)]
pub enum FollowError {
    #[error(transparent)]
    Index(#[from] IndexError),
    #[error("the node's chain: {0}")]
    Node(String),
}

/// What a step did.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    /// Blocks applied: look again at once.
    Moved(u64),
    /// At the node's finalized block.
    CaughtUp,
    /// The store waits for the node (to finish warp sync).
    Waiting,
}

pub struct Follower {
    pipeline: HoldingsPipeline,
    tap: Arc<Tap>,
    sync: Sync,
    evm: Option<Arc<EvmIndex>>,
    /// The last block whose events didn't decode, if any since the last that did.
    undecoded: Mutex<Option<u64>>,
    warned: AtomicBool,
}

impl Follower {
    pub fn new(pipeline: HoldingsPipeline, tap: Arc<Tap>, sync: Sync, evm: Option<Arc<EvmIndex>>) -> Self {
        Self { pipeline, tap, sync, evm, undecoded: Mutex::new(None), warned: AtomicBool::new(false) }
    }

    pub fn pipeline(&self) -> &HoldingsPipeline {
        &self.pipeline
    }

    /// The last block applied without its activity (its events didn't decode), if any since.
    pub fn undecoded(&self) -> Option<u64> {
        *self.undecoded.lock().expect("undecoded")
    }

    /// Applies the finalized blocks past the store's head, up to [`STEP_BLOCKS`] of them.
    pub fn step(&self, node: &Handles) -> Result<Progress, FollowError> {
        let client = &node.client;
        let info = client.info();
        let finalized = info.finalized_number;
        let head = self.pipeline.head()?;
        let started = head.last_hash != B256::ZERO;
        let from = if started {
            let at = u32::try_from(head.last_block).map_err(|_| FollowError::Node("a height past u32".to_owned()))?;
            match client.hash(at).map_err(|e| FollowError::Node(e.to_string()))? {
                Some(h) if B256::from(h.0) == head.last_hash => at + 1,
                Some(h) => {
                    return Err(FollowError::Node(format!(
                        "the store's block {at} ({}) isn't the node's ({h:?}): the store is another chain's",
                        head.last_hash
                    )));
                }
                // Below what the node has (a warp sync past it).
                None => return Err(FollowError::Node(format!("the node has no block {at}, where the store is"))),
            }
        } else {
            match self.sync {
                // After genesis (which holds no activity): block 1 is the store's first.
                Sync::Full => 1,
                // Where warp sync landed, once it has.
                Sync::Warp if node.sync_is_major() || finalized == 0 => return Ok(Progress::Waiting),
                Sync::Warp => finalized,
            }
        };
        // The EVM's store, when behind the holdings store, catches up first.
        let evm_from = match &self.evm {
            Some(evm) if !evm.skipped() => match evm.head()? {
                Some(n) => u32::try_from(n + 1).map_err(|_| FollowError::Node("a height past u32".to_owned()))?,
                None => from,
            },
            _ => from,
        };
        let holdings_from = from;
        let from = from.min(evm_from);
        if from > finalized {
            return Ok(Progress::CaughtUp);
        }
        let to = finalized.min(from.saturating_add(STEP_BLOCKS - 1));
        let mut blocks = Vec::with_capacity((to - from + 1) as usize);
        let mut evm_blocks = Vec::new();
        for number in from..=to {
            let hash = client
                .hash(number)
                .map_err(|e| FollowError::Node(e.to_string()))?
                .ok_or_else(|| FollowError::Node(format!("no finalized block {number}")))?;
            let data = match self.tap.take(&hash) {
                Some(d) => d,
                None => Tap::read(client, hash, self.tap.evm())
                    .ok_or_else(|| FollowError::Node(format!("block {number} is gone")))?,
            };
            if data.events.is_none() {
                return Err(FollowError::Node(format!(
                    "block {number}'s state is pruned: the store fell behind what the node keeps"
                )));
            }
            if let (Some(evm), Some(d)) = (&self.evm, &data.evm)
                && number >= evm_from
            {
                evm_blocks.push(executed_block(evm.chain_id(), d));
            }
            if number >= holdings_from {
                blocks.push(self.block(data));
            }
        }
        self.tap.discard_through(to);
        if let Some(evm) = &self.evm {
            evm.apply(evm_blocks, u64::from(to))?;
        }
        let applied = blocks.len() as u64;
        if !blocks.is_empty() {
            self.pipeline.handle(HoldingsEvent::Commit { blocks, finalized: Some(u64::from(to)) })?;
        }
        Ok(Progress::Moved(applied.max(1)))
    }

    fn block(&self, data: Imported) -> HoldingsBlock {
        let number = u64::from(data.number);
        let activity = match data.events.as_deref().map(decode_events) {
            Some(Ok(events)) => {
                *self.undecoded.lock().expect("undecoded") = None;
                activity(&events, &data)
            }
            Some(Err(e)) => {
                if !self.warned.swap(true, Ordering::Relaxed) {
                    tracing::warn!(block = number, error = %e,
                        "a block's events don't decode with megarpc's runtime (is the chain's newer?): no activity for them");
                }
                *self.undecoded.lock().expect("undecoded") = Some(number);
                Vec::new()
            }
            None => Vec::new(),
        };
        HoldingsBlock {
            number,
            hash: B256::from(data.hash.0),
            parent_hash: B256::from(data.parent.0),
            timestamp: data.timestamp_ms / 1000,
            activity,
            ..HoldingsBlock::default()
        }
    }
}

impl Handles {
    fn sync_is_major(&self) -> bool {
        sp_consensus::SyncOracle::is_major_syncing(&*self.sync)
    }
}

pub type Events = Vec<EventRecord<RuntimeEvent, H256>>;

pub fn decode_events(raw: &[u8]) -> Result<Events, parity_scale_codec::Error> {
    Events::decode(&mut &raw[..])
}

fn account(a: &sp_runtime::AccountId32) -> AccountId {
    AccountId::new(<[u8; 32]>::from(a.clone()).to_vec())
}

/// What a block's events did to accounts' TAO and alpha.
pub fn activity(events: &Events, block: &Imported) -> Vec<Activity> {
    use pallet_balances::Event as B;
    use pallet_subtensor::Event as S;
    let mut out = Vec::new();
    for record in events {
        let (txid, tx_index) = match record.phase {
            Phase::ApplyExtrinsic(i) => match block.extrinsics.get(i as usize) {
                Some(h) => (B256::from(h.0), i),
                None => continue,
            },
            _ => (B256::from(block.hash.0), u32::MAX),
        };
        let mut add = |who: &sp_runtime::AccountId32, asset: AssetId, received: u64, sent: u64| {
            if received == 0 && sent == 0 {
                return;
            }
            out.push(Activity {
                txid,
                tx_index,
                account: account(who),
                asset,
                received: U256::from(received),
                sent: U256::from(sent),
            });
        };
        let tao = |b: subtensor_runtime_common::TaoBalance| u64::from(b);
        let alpha = |netuid: subtensor_runtime_common::NetUid, hotkey: &sp_runtime::AccountId32| AssetId::Alpha {
            netuid: u16::from(netuid),
            hotkey: B256::from(<[u8; 32]>::from(hotkey.clone())),
        };
        match &record.event {
            RuntimeEvent::Balances(e) => match e {
                B::Transfer { from, to, amount } => {
                    add(from, AssetId::Native, 0, tao(*amount));
                    add(to, AssetId::Native, tao(*amount), 0);
                }
                B::Deposit { who, amount } | B::Minted { who, amount } | B::Restored { who, amount } => {
                    add(who, AssetId::Native, tao(*amount), 0);
                }
                B::Withdraw { who, amount }
                | B::Burned { who, amount }
                | B::Slashed { who, amount }
                | B::Suspended { who, amount } => add(who, AssetId::Native, 0, tao(*amount)),
                B::DustLost { account, amount } => add(account, AssetId::Native, 0, tao(*amount)),
                B::ReserveRepatriated { from, to, amount, .. } => {
                    add(from, AssetId::Native, 0, tao(*amount));
                    add(to, AssetId::Native, tao(*amount), 0);
                }
                _ => {}
            },
            RuntimeEvent::SubtensorModule(e) => match e {
                S::StakeAdded(coldkey, hotkey, _, amount, netuid, _) => {
                    add(coldkey, alpha(*netuid, hotkey), u64::from(*amount), 0);
                }
                S::StakeRemoved(coldkey, hotkey, _, amount, netuid, _)
                | S::AlphaRecycled(coldkey, hotkey, amount, netuid)
                | S::AlphaBurned(coldkey, hotkey, amount, netuid) => {
                    add(coldkey, alpha(*netuid, hotkey), 0, u64::from(*amount));
                }
                S::AutoStakeAdded { netuid, destination, hotkey, incentive, .. } => {
                    add(destination, alpha(*netuid, hotkey), u64::from(*incentive), 0);
                }
                _ => {}
            },
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use parity_scale_codec::Encode;
    use subtensor_runtime_common::{AlphaBalance, NetUid, TaoBalance};

    fn key(b: u8) -> sp_runtime::AccountId32 {
        sp_runtime::AccountId32::new([b; 32])
    }

    fn record(phase: Phase, event: RuntimeEvent) -> EventRecord<RuntimeEvent, H256> {
        EventRecord { phase, event, topics: Vec::new() }
    }

    #[test]
    fn events_become_tao_and_alpha_activity() {
        let (alice, bob, hot) = (key(1), key(2), key(9));
        let events: Events = vec![
            record(
                Phase::ApplyExtrinsic(0),
                RuntimeEvent::Balances(pallet_balances::Event::Transfer {
                    from: alice.clone(),
                    to: bob.clone(),
                    amount: TaoBalance::from(500u64),
                }),
            ),
            record(
                Phase::ApplyExtrinsic(1),
                RuntimeEvent::Balances(pallet_balances::Event::Withdraw {
                    who: bob.clone(),
                    amount: TaoBalance::from(7u64),
                }),
            ),
            record(
                Phase::ApplyExtrinsic(1),
                RuntimeEvent::SubtensorModule(pallet_subtensor::Event::StakeAdded(
                    bob.clone(),
                    hot.clone(),
                    TaoBalance::from(100u64),
                    AlphaBalance::from(80u64),
                    NetUid::from(3u16),
                    0,
                )),
            ),
            // Emissions at the block's start: the block's own activity.
            record(
                Phase::Initialization,
                RuntimeEvent::Balances(pallet_balances::Event::Deposit {
                    who: alice.clone(),
                    amount: TaoBalance::from(1u64),
                }),
            ),
            // An extrinsic the block doesn't have: skipped.
            record(
                Phase::ApplyExtrinsic(7),
                RuntimeEvent::Balances(pallet_balances::Event::Deposit {
                    who: alice.clone(),
                    amount: TaoBalance::from(2u64),
                }),
            ),
        ];
        let block = Imported {
            hash: H256::repeat_byte(0xbb),
            extrinsics: vec![H256::repeat_byte(0xe0), H256::repeat_byte(0xe1)],
            ..Imported::default()
        };
        let decoded = decode_events(&events.encode()).unwrap();
        let out = activity(&decoded, &block);
        let id = |a: &sp_runtime::AccountId32| account(a);
        let alpha = AssetId::Alpha { netuid: 3, hotkey: B256::repeat_byte(9) };
        let got: Vec<_> =
            out.iter().map(|a| (a.txid, a.tx_index, a.account.clone(), a.asset.clone(), a.received, a.sent)).collect();
        assert_eq!(
            got,
            vec![
                (B256::repeat_byte(0xe0), 0, id(&alice), AssetId::Native, U256::ZERO, U256::from(500)),
                (B256::repeat_byte(0xe0), 0, id(&bob), AssetId::Native, U256::from(500), U256::ZERO),
                (B256::repeat_byte(0xe1), 1, id(&bob), AssetId::Native, U256::ZERO, U256::from(7)),
                (B256::repeat_byte(0xe1), 1, id(&bob), alpha, U256::from(80), U256::ZERO),
                (B256::repeat_byte(0xbb), u32::MAX, id(&alice), AssetId::Native, U256::from(1), U256::ZERO),
            ]
        );
    }

    #[test]
    fn events_of_another_runtime_dont_decode() {
        assert!(decode_events(&[0x04, 0xff, 0xff]).is_err());
    }
}
