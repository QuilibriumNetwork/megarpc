//! How the API and indexer read a chain's state without depending on the
//! client that executes it.

use alloy_primitives::{Address, B256, Bytes, U256};
use async_trait::async_trait;

use crate::AssetId;

/// Which state to read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlockRef {
    /// The block the indexer has fully applied, so state and index agree.
    #[default]
    IndexedHead,
    Number(u64),
    Hash(B256),
    /// The node's finalized block.
    Finalized,
}

/// The result of a read-only contract call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallOutcome {
    Success(Bytes),
    /// The call reverted, with the revert data.
    Revert(Bytes),
}

/// A native balance and the block it was read at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BalanceAt {
    pub balance: U256,
    pub block_number: u64,
}

/// Liveness of a chain's backend.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainHealth {
    pub healthy: bool,
    /// Why the chain is unhealthy, or what its data is trusted on.
    pub detail: String,
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// The requested state isn't available (pruned, not yet synced, or the
    /// chain isn't executed by this deployment).
    #[error("state unavailable: {0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
}

/// Runs read-only contract calls against a chain's state.
#[async_trait]
pub trait ContractCaller: Send + Sync {
    async fn call(&self, to: Address, data: Bytes, at: BlockRef) -> Result<CallOutcome, BackendError>;
}

/// What a unique item carries, served as it was inscribed (an Ordinals inscription's body).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Content {
    pub content_type: Option<String>,
    /// How the body is encoded (`br`, `gzip`), as an HTTP `Content-Encoding`.
    pub content_encoding: Option<String>,
    pub body: Bytes,
}

/// A chain as seen by the API: its state and its health.
#[async_trait]
pub trait ChainBackend: ContractCaller {
    async fn native_balance(&self, owner: Address, at: BlockRef) -> Result<BalanceAt, BackendError>;

    fn health(&self) -> ChainHealth;

    /// An item's content, for chains whose items carry it; `None` when there is none.
    async fn content(&self, _asset: &AssetId) -> Result<Option<Content>, BackendError> {
        Ok(None)
    }

    /// The chain's whole account state, for chains whose node can enumerate it (the private
    /// query tables are built from it).
    fn accounts(&self) -> Option<std::sync::Arc<dyn AccountSource>> {
        None
    }
}

/// An account in a node's state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountView {
    pub nonce: u64,
    pub balance: U256,
    /// For accounts with code.
    pub code_hash: Option<B256>,
}

/// Where a scan of a node's accounts ([`AccountSource::scan`]) ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanEnd {
    /// The block the scan's first chunk was read at: every account changed after it may have
    /// been read at a later state, so callers replay the change sets from the next block on.
    pub first_block: u64,
    /// Whether the scan read to the end of the state (otherwise `visit` stopped it).
    pub finished: bool,
}

/// A chain's account state, read in bulk and by block (blocking calls).
pub trait AccountSource: Send + Sync {
    /// Calls `visit` with (keccak256(address), account) for every account in the node's
    /// persisted state, in key order from just after `after` (from the start with `None`),
    /// reading in bounded chunks, until `visit` returns `false`. A scan stopped and resumed after
    /// its last key reads every account once.
    fn scan(
        &self,
        after: Option<B256>,
        visit: &mut dyn FnMut(B256, AccountView) -> bool,
    ) -> Result<ScanEnd, BackendError>;

    /// The block the node's persisted state is at: a scan started now reads at it or later.
    fn state_block(&self) -> Result<u64, BackendError>;

    /// The addresses whose accounts changed in canonical block `number`; `None` when the node no
    /// longer holds that block's change set.
    fn changed(&self, number: u64) -> Result<Option<Vec<Address>>, BackendError>;

    /// `address`'s account after block `at`.
    fn account(&self, address: Address, at: B256) -> Result<Option<AccountView>, BackendError>;
}

/// A chain's node's own JSON-RPC, for requests megarpc passes through unchanged.
#[async_trait]
pub trait NodeRpc: Send + Sync {
    /// Runs one JSON-RPC request (a JSON object) and returns the node's response object.
    async fn raw(&self, request: &str) -> Result<String, BackendError>;

    /// Whether the node serves `method`.
    fn serves(&self, method: &str) -> bool;
}
