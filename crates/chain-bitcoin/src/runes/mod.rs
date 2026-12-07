//! Runes, by ord's rules (ord 0.29.1 and its `ordinals` crate, CC0): etchings, mints and
//! transfers from the network's first rune height on (mainnet 840,000). Each output's runes are
//! fungible balances of the script it pays.

pub mod state;
pub mod updater;

pub use state::{Counters, RuneEntry, RuneRows, Terms};
pub use updater::{first_rune_height, index_block};
