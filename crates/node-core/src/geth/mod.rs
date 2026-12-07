//! Reading a geth database (Pebble) without geth: its tables, write-ahead log and manifest
//! ([`db`], [`sst`], [`log`]), and geth's flat state ("snapshot", [`state`]): the accounts, slots
//! and code by hash at the state root the flat state is of. Arbitrum's Nitro genesis is imported
//! from a Nitro database this way (`chain-arbitrum`'s `nitro_genesis`), and an OP chain's first
//! state from an op-geth chaindata (`chain-op`'s `state_copy`).

pub mod db;
pub mod log;
pub mod sst;
pub mod state;
