//! What executing a block leaves for the next one: its time and its executed gas time (SAE's
//! clock; [`crate::gastime`]). From Helicon a block pays its parent's executed gas time's price,
//! which no header carries until a later block settles the parent, so the executor records every
//! block's as it finishes, and checks each header's settlement markers against its records.
//!
//! Records are by height: megarpc executes only accepted blocks, which Snowman never reverts.
//! Each holds its block's hash, so a record for another block at that height shows.

use std::collections::BTreeMap;
use std::sync::Mutex;

use alloy_primitives::B256;

use crate::gastime::GasTime;

/// A block's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Executed {
    pub hash: B256,
    pub timestamp: u64,
    pub gas_time: GasTime,
}

impl Executed {
    /// The record's encoding: hash, timestamp, then the gas time's.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 8 + 57);
        out.extend_from_slice(self.hash.as_slice());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.gas_time.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 + 8 + 57 {
            return None;
        }
        Some(Self {
            hash: B256::from_slice(&bytes[..32]),
            timestamp: u64::from_be_bytes(bytes[32..40].try_into().ok()?),
            gas_time: GasTime::from_bytes(&bytes[40..])?,
        })
    }
}

/// Where executed blocks' records live.
pub trait GasClocks: Send + Sync + std::fmt::Debug {
    fn get(&self, number: u64) -> Option<Executed>;
    fn put(&self, number: u64, executed: Executed);
}

/// Records in memory (replays and tests).
#[derive(Debug, Default)]
pub struct MemoryClocks(Mutex<BTreeMap<u64, Executed>>);

impl GasClocks for MemoryClocks {
    fn get(&self, number: u64) -> Option<Executed> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&number).copied()
    }

    fn put(&self, number: u64, executed: Executed) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(number, executed);
    }
}

/// Records in megarpc's store (the chain's family data).
#[derive(Debug)]
pub struct StoreClocks {
    store: std::sync::Arc<megarpc_store::ChainStore>,
}

impl StoreClocks {
    pub fn new(store: std::sync::Arc<megarpc_store::ChainStore>) -> Self {
        Self { store }
    }

    fn key(number: u64) -> Vec<u8> {
        let mut key = b"avalanche/gas-time/".to_vec();
        key.extend_from_slice(&number.to_be_bytes());
        key
    }
}

impl GasClocks for StoreClocks {
    fn get(&self, number: u64) -> Option<Executed> {
        match self.store.hot().family_data(&Self::key(number)) {
            Ok(Some(raw)) => Executed::from_bytes(&raw),
            Ok(None) => None,
            Err(e) => {
                tracing::error!(block = number, error = %e, "reading the block's gas time");
                None
            }
        }
    }

    fn put(&self, number: u64, executed: Executed) {
        if let Err(e) = self.store.hot().set_family_data(&Self::key(number), &executed.to_bytes()) {
            tracing::error!(block = number, error = %e, "recording the block's gas time");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gastime::{GasPriceConfig, GasTime};

    #[test]
    fn records_round_trip() {
        let config = GasPriceConfig { target_to_excess_scaling: 87, min_price: 7, static_pricing: false };
        let gas_time = GasTime::new(1_790_089_200, 123_000_000, 2_000_000, 25_000_000_000, config).unwrap();
        let executed = Executed { hash: B256::repeat_byte(3), timestamp: 1_790_089_200, gas_time };
        assert_eq!(Executed::from_bytes(&executed.to_bytes()), Some(executed));
    }
}
