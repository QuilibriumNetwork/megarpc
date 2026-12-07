//! Shared data model for megarpc: chains (CAIP-2 ids), tokens, transfers,
//! balance deltas, sync state, the chain-neutral executed block model
//! produced by embedded EVM nodes, the non-EVM chains' holdings model
//! (accounts and assets in each chain's own form, UTXOs), and the traits
//! the API uses to read node state.

mod backend;
mod balance;
mod block;
mod chain;
mod executed;
mod holdings;
mod query;
mod token;
mod transfer;

pub use backend::{
    AccountSource, AccountView, BackendError, BalanceAt, BlockRef, CallOutcome, ChainBackend, ChainHealth, Content,
    ContractCaller, NodeRpc, ScanEnd,
};
pub use balance::{BalanceDelta, Erc721Ownership, Erc1155Balance, TokenBalance};
pub use block::{IndexedBlock, SyncState};
pub use chain::{ChainId, ChainIdError, Namespace};
pub use executed::{
    AccountDiff, ChainEvent, ExecutedBlock, ExecutedTx, FeeChange, Header, InternalTransfer, LogEntry, SystemCredit,
    Uncle, Withdrawal,
};
pub use holdings::{
    AccountId, Activity, AssetId, AssetInfo, Holding, HoldingChange, HoldingsBlock, HoldingsEvent, InscriptionId,
    OutPoint, RuneId, StateWrite, Ticker, Utxo,
};
pub use query::{TransferDirection, TransferQuery};
pub use token::{NftMetadata, TokenMetadata, TokenType};
pub use transfer::{Provenance, Transfer, TransferKind};

pub use alloy_primitives::{Address, B256, Bytes, I256, U256};
