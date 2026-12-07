//! The chain-neutral view of an executed block. Each chain family's
//! execution extension converts its node's output into this, so the indexer
//! never depends on a particular client.

use alloy_primitives::{Address, B256, Bytes, I256, U256};
use serde::{Deserialize, Serialize};

use crate::ChainId;

/// A block after execution: its transactions with their outcomes and logs,
/// plus the net native balance change of every account the block touched.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutedBlock {
    pub chain_id: ChainId,
    pub header: Header,
    pub txs: Vec<ExecutedTx>,
    pub withdrawals: Vec<Withdrawal>,
    pub uncles: Vec<Uncle>,
    /// Native balance before and after the block for every account whose
    /// balance changed, including changes made outside transactions
    /// (rewards, withdrawals, system calls, irregular state changes).
    pub account_diffs: Vec<AccountDiff>,
    /// Native currency the chain's system calls credited after the
    /// transactions (Gnosis's block reward contract), when the block was
    /// re-executed to find out.
    #[serde(default)]
    pub system_credits: Vec<SystemCredit>,
}

/// Native currency credited to an account by a system call, not by any
/// transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemCredit {
    pub address: Address,
    pub amount: U256,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    /// Unix seconds.
    pub timestamp: u64,
    pub coinbase: Address,
    /// Absent before EIP-1559.
    pub base_fee: Option<U256>,
    /// Zero for proof-of-stake blocks.
    pub difficulty: U256,
    /// Some chains carry protocol parameters here (Taiko's base fee share).
    #[serde(default)]
    pub extra_data: Bytes,
}

/// A transaction and its execution outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutedTx {
    pub hash: B256,
    pub index: u32,
    pub from: Address,
    /// `None` for contract creation.
    pub to: Option<Address>,
    /// The contract a creation transaction deployed.
    pub created: Option<Address>,
    pub value: U256,
    pub success: bool,
    /// Native currency minted to `from` by an OP-stack deposit.
    pub mint: Option<U256>,
    pub gas_used: u64,
    /// What the sender paid per unit of gas; `None` when the transaction
    /// pays no execution fee (deposits).
    pub effective_gas_price: Option<U256>,
    pub blob_gas_used: u64,
    pub blob_gas_price: Option<U256>,
    pub logs: Vec<LogEntry>,
    /// Native balance changes the transaction makes besides its value, its gas fee and its
    /// mint: on the OP stack, the L1 data fee and the operator fee, which the sender pays to
    /// their fee vaults, and an SDM refund's settlement. Empty elsewhere.
    #[serde(default)]
    pub extra_fees: Vec<FeeChange>,
}

/// A native balance change a transaction's fees make outside its gas fee (see
/// [`ExecutedTx::extra_fees`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeChange {
    pub address: Address,
    pub delta: I256,
}

/// A log emitted by a transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// The log's position within the block.
    pub index: u32,
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
}

/// An EIP-4895 withdrawal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withdrawal {
    pub index: u64,
    pub validator: u64,
    pub address: Address,
    /// Denominated in gwei.
    pub amount_gwei: u64,
}

/// An uncle (ommer) included by a proof-of-work block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uncle {
    pub number: u64,
    pub coinbase: Address,
}

/// One account's native balance before and after a block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDiff {
    pub address: Address,
    pub before: U256,
    pub after: U256,
}

/// A native transfer made by an internal call, found by re-executing a
/// transaction with a transfer inspector. The transaction's own top-level
/// value is not included; it comes from [`ExecutedTx::value`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternalTransfer {
    pub tx_index: u32,
    /// Order within the transaction.
    pub seq: u32,
    pub from: Address,
    pub to: Address,
    pub value: U256,
    /// The value was destroyed rather than sent (`to` is then the zero
    /// address).
    #[serde(default)]
    pub burn: bool,
}

/// What an execution extension reports to the indexer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainEvent {
    /// Blocks newly part of the canonical chain, oldest first.
    Commit {
        blocks: Vec<ExecutedBlock>,
        /// The chain's finalized block, when it signals one.
        finalized: Option<u64>,
    },
    /// Blocks no longer canonical, newest first, as (number, hash).
    Revert { blocks: Vec<(u64, B256)> },
}
