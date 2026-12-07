//! megarpc: Celo's batch authentication (Espresso), ported from celo-org/celo-kona `main`
//! (`crates/kona/derive/src/batch_auth.rs`, MIT), the companion of celo-org/optimism#445.
//!
//! From its Espresso fork a chain authenticates batches by event: the `BatchAuthenticator`
//! contract emits `BatchInfoAuthenticated(bytes32 commitment, address indexed caller)` for a batch
//! before it's posted. Once enforced (an L1 origin time at least the fork's plus
//! [`BATCH_AUTH_ENFORCEMENT_DELAY_SECS`]), a batcher transaction counts only if its commitment (the
//! calldata's keccak, or the keccak of its blob hashes concatenated) was authenticated within the
//! last [`BATCH_AUTH_LOOKBACK_WINDOW`] L1 blocks and its sender is that event's caller (the newest
//! event's, when several authenticate it). Before then a batch counts if its sender is the batcher,
//! as on OP.

use crate::ChainProvider;
use alloc::{collections::BTreeMap, vec::Vec};
use alloy_consensus::{Receipt, TxEnvelope, TxReceipt, transaction::SignerRecoverable};
use alloy_primitives::{Address, B256, b256, keccak256};
use kona_protocol::BlockInfo;

/// `keccak256("BatchInfoAuthenticated(bytes32,address)")`.
pub const BATCH_INFO_AUTHENTICATED_TOPIC: B256 =
    b256!("731978a77d438b0ea35a9034fb28d9cf9372e1649f18c213110adcfab65c5c5c");

/// How many L1 blocks back an authentication counts (the block itself and its 100 ancestors).
pub const BATCH_AUTH_LOOKBACK_WINDOW: u64 = 100;

/// The grace period after the fork before authentication is enforced: the lookback window at
/// 12-second slots (op-node's `BatchAuthEnforcementDelaySecs`).
pub const BATCH_AUTH_ENFORCEMENT_DELAY_SECS: u64 = BATCH_AUTH_LOOKBACK_WINDOW * 12;

/// A chain's batch authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchAuthConfig {
    /// The `BatchAuthenticator` contract on L1.
    pub authenticator_address: Address,
    /// The Espresso fork's time.
    pub espresso_time: u64,
}

impl BatchAuthConfig {
    /// Whether the fork is active for an L1 origin at `l1_origin_time`.
    pub const fn is_active(&self, l1_origin_time: u64) -> bool {
        l1_origin_time >= self.espresso_time
    }

    /// Whether authentication is enforced for an L1 origin at `l1_origin_time`.
    pub const fn is_enforced(&self, l1_origin_time: u64) -> bool {
        self.is_active(l1_origin_time)
            && l1_origin_time >= self.espresso_time.wrapping_add(BATCH_AUTH_ENFORCEMENT_DELAY_SECS)
    }
}

/// A calldata batch's commitment.
pub fn calldata_batch_hash(data: &[u8]) -> B256 {
    keccak256(data)
}

/// A blob batch's commitment: its blob hashes concatenated.
pub fn blob_batch_hash(blob_hashes: &[B256]) -> B256 {
    let mut concatenated = Vec::with_capacity(32 * blob_hashes.len());
    for hash in blob_hashes {
        concatenated.extend_from_slice(hash.as_slice());
    }
    keccak256(&concatenated)
}

/// The authentications in one block's receipts (a later one in the block wins).
pub fn auth_events(receipts: &[Receipt], authenticator: Address) -> BTreeMap<B256, Address> {
    let mut events = BTreeMap::new();
    for receipt in receipts.iter().filter(|r| r.status()) {
        for log in &receipt.logs {
            let topics = log.topics();
            if log.address == authenticator
                && topics.len() >= 2
                && topics[0] == BATCH_INFO_AUTHENTICATED_TOPIC
                && log.data.data.len() >= 32
            {
                events.insert(B256::from_slice(&log.data.data[..32]), Address::from_word(topics[1]));
            }
        }
    }
    events
}

/// Lookback caches: each block's authentications and headers.
#[derive(Debug, Clone, Default)]
pub struct BatchAuthCache {
    events: BTreeMap<B256, BTreeMap<B256, Address>>,
    headers: BTreeMap<B256, BlockInfo>,
}

impl BatchAuthCache {
    fn trim(&mut self) {
        let cap = (BATCH_AUTH_LOOKBACK_WINDOW as usize) * 4;
        while self.events.len() > cap {
            let key = *self.events.keys().next().expect("non-empty");
            self.events.remove(&key);
        }
        while self.headers.len() > cap {
            let key = *self.headers.keys().next().expect("non-empty");
            self.headers.remove(&key);
        }
    }
}

/// The batches authenticated within the lookback window ending at `block`, with their callers
/// (the newest authentication of each).
pub async fn authenticated_batches<CP: ChainProvider + Send>(
    provider: &mut CP,
    block: &BlockInfo,
    authenticator: Address,
    cache: &mut BatchAuthCache,
) -> Result<BTreeMap<B256, Address>, CP::Error> {
    let mut all = BTreeMap::new();
    let mut current = *block;
    loop {
        let events = match cache.events.get(&current.hash) {
            Some(events) => events.clone(),
            None => {
                let receipts = provider.receipts_by_hash(current.hash).await?;
                let events = auth_events(&receipts, authenticator);
                cache.events.insert(current.hash, events.clone());
                events
            }
        };
        for (commitment, caller) in events {
            all.entry(commitment).or_insert(caller);
        }
        if current.number == 0 || block.number - current.number >= BATCH_AUTH_LOOKBACK_WINDOW {
            break;
        }
        let parent_hash = current.parent_hash;
        current = match cache.headers.get(&parent_hash) {
            Some(parent) => *parent,
            None => {
                let header = provider.header_by_hash(parent_hash).await?;
                let parent = BlockInfo {
                    hash: parent_hash,
                    number: header.number,
                    parent_hash: header.parent_hash,
                    timestamp: header.timestamp,
                };
                cache.headers.insert(parent_hash, parent);
                parent
            }
        };
    }
    cache.trim();
    Ok(all)
}

/// Whether a batcher transaction counts: by event once enforced, else by its sender.
pub fn is_batch_authorized(
    tx: &TxEnvelope,
    batch_hash: B256,
    config: Option<&BatchAuthConfig>,
    authenticated: &BTreeMap<B256, Address>,
    batcher_address: Address,
    l1_origin_time: u64,
) -> bool {
    if let Some(config) = config
        && config.is_enforced(l1_origin_time)
    {
        let Some(&caller) = authenticated.get(&batch_hash) else { return false };
        return tx.recover_signer().is_ok_and(|sender| sender == caller);
    }
    tx.recover_signer().unwrap_or_default() == batcher_address
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloy_primitives::{Bytes, Log, LogData, address};

    #[test]
    fn enforcement_waits_out_the_grace_period() {
        let config = BatchAuthConfig { authenticator_address: Address::ZERO, espresso_time: 1_000 };
        assert!(!config.is_active(999));
        assert!(config.is_active(1_000) && !config.is_enforced(1_000));
        assert!(config.is_enforced(1_000 + BATCH_AUTH_ENFORCEMENT_DELAY_SECS));
    }

    #[test]
    fn events_are_read_from_the_authenticator() {
        let authenticator = address!("00000000000000000000000000000000000000aa");
        let caller = address!("00000000000000000000000000000000000000bb");
        let commitment = B256::repeat_byte(7);
        let log = |address| Log {
            address,
            data: LogData::new_unchecked(
                vec![BATCH_INFO_AUTHENTICATED_TOPIC, caller.into_word()],
                Bytes::copy_from_slice(commitment.as_slice()),
            ),
        };
        let receipts = vec![Receipt {
            status: true.into(),
            cumulative_gas_used: 0,
            logs: vec![log(authenticator), log(Address::ZERO)],
        }];
        let events = auth_events(&receipts, authenticator);
        assert_eq!(events.len(), 1);
        assert_eq!(events[&commitment], caller);
        assert_eq!(blob_batch_hash(&[B256::ZERO, B256::ZERO]), keccak256([0u8; 64]));
    }
}
