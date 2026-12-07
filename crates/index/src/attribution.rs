//! Chain-specific native balance changes made outside transactions.

use std::collections::BTreeMap;

use alloy_primitives::{Address, I256, U256};
use megarpc_types::ExecutedBlock;

use crate::native::add;

/// Explains the native balance changes a chain's consensus rules make on
/// top of its transactions' transfers and fee debits: where fees go, block
/// rewards, withdrawals, irregular state changes.
pub trait FamilyAttribution: Send + Sync {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256>;
}

/// The DAO hard fork's irregular state change: at `block`, every balance in
/// `drain` moved to `refund`.
#[derive(Clone, Debug)]
pub struct DaoFork {
    pub block: u64,
    pub drain: Vec<Address>,
    pub refund: Address,
}

/// Ethereum mainnet's rules.
#[derive(Clone, Debug)]
pub struct EthereumAttribution {
    pub byzantium_block: u64,
    pub constantinople_block: u64,
    pub dao: Option<DaoFork>,
}

impl EthereumAttribution {
    const FRONTIER_REWARD: u128 = 5_000_000_000_000_000_000;
    const BYZANTIUM_REWARD: u128 = 3_000_000_000_000_000_000;
    const CONSTANTINOPLE_REWARD: u128 = 2_000_000_000_000_000_000;
    const GWEI: u64 = 1_000_000_000;

    /// Mainnet's fork heights. The DAO drain list comes from the execution
    /// client's chain spec.
    pub fn mainnet(dao: Option<DaoFork>) -> Self {
        Self { byzantium_block: 4_370_000, constantinople_block: 7_280_000, dao }
    }

    /// The proof-of-work block reward; none once blocks stop carrying
    /// difficulty at the merge.
    fn block_reward(&self, block: &ExecutedBlock) -> Option<U256> {
        if block.header.difficulty.is_zero() {
            return None;
        }
        let n = block.header.number;
        Some(U256::from(if n >= self.constantinople_block {
            Self::CONSTANTINOPLE_REWARD
        } else if n >= self.byzantium_block {
            Self::BYZANTIUM_REWARD
        } else {
            Self::FRONTIER_REWARD
        }))
    }
}

impl FamilyAttribution for EthereumAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        let base_fee = block.header.base_fee.unwrap_or_default();

        // The fee recipient gets the priority fee; the base fee and blob fee
        // are burned. Before EIP-1559 it got the whole gas fee.
        for tx in &block.txs {
            if let Some(price) = tx.effective_gas_price {
                let tip = price.saturating_sub(base_fee) * U256::from(tx.gas_used);
                add(&mut changes, block.header.coinbase, I256::from_raw(tip));
            }
        }

        // As go-ethereum's ethash accumulateRewards: each uncle's miner gets
        // (uncle + 8 - block) / 8 of the reward, and the block's miner 1/32
        // of it per uncle on top of the reward itself.
        if let Some(reward) = self.block_reward(block) {
            let mut miner = reward;
            for uncle in &block.uncles {
                let depth_share = U256::from(uncle.number + 8).saturating_sub(U256::from(block.header.number));
                add(&mut changes, uncle.coinbase, I256::from_raw((depth_share * reward) >> 3));
                miner += reward >> 5;
            }
            add(&mut changes, block.header.coinbase, I256::from_raw(miner));
        }

        for w in &block.withdrawals {
            add(&mut changes, w.address, I256::from_raw(U256::from(w.amount_gwei) * U256::from(Self::GWEI)));
        }

        // The DAO fork moved the drained balances as they stood before the
        // block's transactions ran.
        if let Some(dao) = self.dao.as_ref().filter(|d| d.block == block.header.number) {
            let mut moved = U256::ZERO;
            for addr in &dao.drain {
                let before = block.account_diffs.iter().find(|d| d.address == *addr).map_or(U256::ZERO, |d| d.before);
                add(&mut changes, *addr, -I256::from_raw(before));
                moved += before;
            }
            add(&mut changes, dao.refund, I256::from_raw(moved));
        }
        changes
    }
}
