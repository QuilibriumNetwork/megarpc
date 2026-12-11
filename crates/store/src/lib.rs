//! megarpc storage, one instance per chain.
//!
//! - [`HotStore`] (RocksDB) holds current token state: balances, owner lists,
//!   NFT ownership, block hashes, revert data and the sync cursor.
//! - [`ColdStore`] (SQLite) holds history: transfers, indexed blocks and
//!   token metadata.
//! - [`ChainStore`] commits to both and repairs the gap a crash can leave
//!   between them.
//! - [`HoldingsStore`] (RocksDB) is all a non-EVM chain keeps: current
//!   holdings, unspent outputs and a window of recent activity.

mod chain;
pub mod cold;
pub mod holdings;
pub mod hot;

pub use chain::ChainStore;
pub use cold::{ColdStore, TransferPage};
pub use holdings::{ActivityEntry, HoldingsStore, StateHoldings};
pub use hot::{BalanceSource, HotStore, OwnerHoldings, StoreEvent};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("rocksdb: {0}")]
    Rocks(#[from] rocksdb::Error),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("corrupt {what}: {detail}")]
    Corrupt { what: &'static str, detail: String },
    #[error("no revert data for block {0}")]
    NoRevertData(u64),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;
