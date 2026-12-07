//! Monad's chains: revisions by time (`category/execution/monad/chain`), what each switches on
//! (`category/vm/evm/traits.hpp`, `MonadTraits`), and the genesis.

use std::sync::OnceLock;

use alloy_consensus::Header;
use alloy_genesis::{Genesis, GenesisAccount};
use alloy_primitives::{Address, B256, U256, address, b256, bytes};
use alloy_trie::EMPTY_ROOT_HASH;

/// Monad's revisions, in order (`monad_revision`). Mainnet ran TWO from genesis and never ran
/// FOUR or FIVE alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Revision {
    #[default]
    Zero,
    One,
    Two,
    Three,
    Four,
    Five,
    Six,
    Seven,
    Eight,
    Nine,
    Ten,
}

/// The Ethereum revision a Monad revision runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EthRevision {
    Cancun,
    Prague,
    Osaka,
}

/// What a revision switches on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub revision: Revision,
    pub eth: EthRevision,
    /// EIP-2935's history storage (from SIX).
    pub history_storage: bool,
    /// The P-256 precompile, EIP-7951 (from FOUR).
    pub p256: bool,
    /// A transaction pays for its whole gas limit; no refunds (from ONE).
    pub charges_gas_limit: bool,
    /// Pricing version 1: cold account access 10,000 gas, cold storage 8,000 (from SEVEN).
    pub repriced_cold_access: bool,
    /// The reserve balance check reads an account's current code hash (from EIGHT), and exempts
    /// a contract created and self-destructed in the transaction (from NINE).
    pub reserve_uses_recent_code_hash: bool,
    pub reserve_skips_init_selfdestruct: bool,
    /// MIP-3 and MIP-4 (from NINE).
    pub mip3: bool,
    pub mip4: bool,
    /// MIP-8, storage pages (from TEN).
    pub storage_pages: bool,
    /// System transactions into the staking contract (from FOUR).
    pub system_transactions: bool,
    /// The consensus header's version: 0, 1 from THREE, 2 (with the base fee) from FOUR.
    pub consensus_header_version: u8,
    /// The largest contract (128 KiB from TWO) and initcode (256 KiB from FOUR).
    pub max_code_size: usize,
    pub max_initcode_size: usize,
}

impl Revision {
    pub fn rules(self) -> Rules {
        let eth = if self >= Revision::Nine {
            EthRevision::Osaka
        } else if self >= Revision::Four {
            EthRevision::Prague
        } else {
            EthRevision::Cancun
        };
        Rules {
            revision: self,
            eth,
            history_storage: self >= Revision::Six,
            p256: self >= Revision::Four,
            charges_gas_limit: self >= Revision::One,
            repriced_cold_access: self >= Revision::Seven,
            reserve_uses_recent_code_hash: self >= Revision::Eight,
            reserve_skips_init_selfdestruct: self >= Revision::Nine,
            mip3: self >= Revision::Nine,
            mip4: self >= Revision::Nine,
            storage_pages: self >= Revision::Ten,
            system_transactions: self >= Revision::Four,
            consensus_header_version: if self >= Revision::Four {
                2
            } else if self >= Revision::Three {
                1
            } else {
                0
            },
            max_code_size: if self >= Revision::Two { 128 * 1024 } else { 24_576 },
            max_initcode_size: if self >= Revision::Four { 256 * 1024 } else { 49_152 },
        }
    }
}

/// The lowest base fee, in wei (`monad_min_base_fee_wei`).
pub const MIN_BASE_FEE: u64 = 100_000_000_000;

/// A Monad chain.
#[derive(Clone, Debug)]
pub struct MonadChain {
    pub name: &'static str,
    pub chain_id: u64,
    /// Revisions and their first timestamps, oldest first.
    pub revisions: &'static [(Revision, u64)],
    /// The first block of each revision after genesis's, where known.
    pub first_blocks: &'static [(Revision, u64)],
    pub genesis: Genesis,
    pub genesis_hash: B256,
}

impl MonadChain {
    /// The revision at `timestamp`.
    pub fn revision(&self, timestamp: u64) -> Revision {
        self.revisions.iter().rev().find(|(_, t)| timestamp >= *t).map_or(self.revisions[0].0, |(r, _)| *r)
    }

    pub fn rules(&self, timestamp: u64) -> Rules {
        self.revision(timestamp).rules()
    }

    /// When `revision` starts, if it's scheduled.
    /// The first block of `revision` (or of the next revision active, if it was skipped).
    pub fn first_block(&self, revision: Revision) -> Option<u64> {
        self.first_blocks.iter().find(|(r, _)| *r >= revision).map(|(_, n)| *n)
    }

    pub fn revision_time(&self, revision: Revision) -> Option<u64> {
        self.revisions.iter().find(|(r, _)| *r >= revision).map(|(_, t)| *t)
    }

    /// The genesis header (`get_genesis_state`): its state root from the allocation.
    pub fn genesis_header(&self, state_root: B256) -> Header {
        Header {
            gas_limit: self.genesis.gas_limit,
            extra_data: self.genesis.extra_data.clone(),
            base_fee_per_gas: Some(0),
            withdrawals_root: Some(EMPTY_ROOT_HASH),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(EMPTY_ROOT_HASH),
            state_root,
            ..Default::default()
        }
    }
}

/// Monad mainnet (chain 143).
pub fn mainnet() -> &'static MonadChain {
    static CHAIN: OnceLock<MonadChain> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let mut genesis = Genesis { gas_limit: 5000, ..Default::default() };
        genesis.extra_data = bytes!("5fc30e623b72ee612c7b388f75c562de73ee347cc2437c4562dee137e386dc0d");
        genesis.config.chain_id = 143;
        genesis.alloc.insert(
            address!("f12cEa359512B8CcD5E7b33B3d308A174837250C"),
            GenesisAccount { balance: U256::from(100_000_000_000_000_000_000_000_000_000_u128), ..Default::default() },
        );
        MonadChain {
            name: "Monad mainnet",
            chain_id: 143,
            revisions: &[
                (Revision::Two, 0),
                (Revision::Three, 1_755_091_800),
                (Revision::Six, 1_762_266_600),
                (Revision::Seven, 1_762_525_800),
                (Revision::Eight, 1_763_649_000),
                (Revision::Nine, 1_773_930_600),
                (Revision::Ten, 1_788_359_400),
            ],
            first_blocks: &[
                (Revision::Three, 15_596_587),
                (Revision::Six, 33_445_554),
                (Revision::Seven, 34_055_967),
                (Revision::Eight, 36_843_385),
                (Revision::Nine, 62_466_234),
                (Revision::Ten, 101_352_493),
            ],
            genesis,
            genesis_hash: b256!("0x0c47353304f22b1c15706367d739b850cda80b5c87bbc335014fef3d88deaac9"),
        }
    })
}

/// The system transactions' sender (`SYSTEM_SENDER`).
pub const SYSTEM_SENDER: Address = address!("6f49a8F621353f12378d0046E7d7e4b9B249DC9e");

#[cfg(test)]
mod tests {
    use alloy_primitives::keccak256;
    use alloy_rlp::Encodable;
    use alloy_trie::{HashBuilder, Nibbles};

    use super::*;

    #[test]
    fn revisions_by_time() {
        let chain = mainnet();
        assert_eq!(chain.revision(0), Revision::Two);
        assert_eq!(chain.revision(1_762_266_599), Revision::Three);
        assert_eq!(chain.revision(1_762_266_600), Revision::Six);
        assert_eq!(chain.revision(1_800_000_000), Revision::Ten);
        assert_eq!(chain.revision_time(Revision::Four), Some(1_762_266_600));
        assert!(chain.rules(1_788_359_400).storage_pages);
        assert_eq!(chain.rules(1_773_930_600).eth, EthRevision::Osaka);
    }

    /// Headers from mainnet hash to their hashes; genesis's from its allocation.
    // The account's extension field exists when reth's `account-ext` is on (the full binary).
    #[allow(clippy::needless_update)]
    #[test]
    fn headers_hash_to_the_chain() {
        let raw: Vec<serde_json::Value> = serde_json::from_str(include_str!("../testdata/headers.json")).unwrap();
        for value in raw {
            let hash: B256 = serde_json::from_value(value["hash"].clone()).unwrap();
            let header: Header = serde_json::from_value(value).unwrap();
            assert_eq!(header.hash_slow(), hash, "block {}", header.number);
        }
        let chain = mainnet();
        let mut leaves: Vec<(B256, Vec<u8>)> = chain
            .genesis
            .alloc
            .iter()
            .map(|(address, account)| {
                let leaf = alloy_trie::TrieAccount {
                    nonce: 0,
                    balance: account.balance,
                    storage_root: EMPTY_ROOT_HASH,
                    code_hash: alloy_primitives::KECCAK256_EMPTY,
                    ..Default::default()
                };
                let mut out = Vec::new();
                leaf.encode(&mut out);
                (keccak256(address), out)
            })
            .collect();
        leaves.sort();
        let mut builder = HashBuilder::default();
        for (key, value) in &leaves {
            builder.add_leaf(Nibbles::unpack(key), value);
        }
        let header = chain.genesis_header(builder.root());
        assert_eq!(header.hash_slow(), chain.genesis_hash);
    }
}
