//! HyperEVM's chain: identity, rule changes by block, and mainnet's genesis allocation.

use std::sync::Arc;

use alloy_genesis::{Genesis, GenesisAccount};
use alloy_primitives::{Address, B256, Bytes, U256, address, b256, hex};
use reth_chainspec::{Chain, ChainSpec, ChainSpecBuilder};

/// HyperEVM mainnet's chain id.
pub const MAINNET: u64 = 999;
/// HyperEVM testnet's chain id.
pub const TESTNET: u64 = 998;

/// The HYPE system address: native HYPE moving between HyperCore and the EVM.
pub const HYPE_SYSTEM: Address = address!("2222222222222222222222222222222222222222");
/// WHYPE, the wrapped-HYPE contract in mainnet's genesis.
pub const WHYPE: Address = address!("5555555555555555555555555555555555555555");
/// CoreWriter, whose logs HyperCore acts on.
pub const CORE_WRITER: Address = address!("3333333333333333333333333333333333333333");

/// The HYPE system contract's code (keccak256 `0xf79e9de9…`), the same on both networks.
pub const HYPE_SYSTEM_CODE: &str = include_str!("genesis/hype_system.hex");
/// WHYPE's code (keccak256 `0xe2e18bc1…`).
pub const WHYPE_CODE: &str = include_str!("genesis/whype.hex");
/// CoreWriter's code (keccak256 `0xba098fb2…`).
pub const CORE_WRITER_CODE: &str = include_str!("genesis/core_writer.hex");

pub const HYPE_SYSTEM_CODE_HASH: B256 = b256!("f79e9de95af9d7ada36fd11ff7da9308976f47f441a8acea9dcfaa8ab703baf2");
pub const WHYPE_CODE_HASH: B256 = b256!("e2e18bc11f218432ca1aabc44b53cce54a78c77ae2d76093a577e0564a77aa04");
pub const CORE_WRITER_CODE_HASH: B256 = b256!("ba098fb2aaeb70bd4ec2ee44904a14009e95de0d93010f20026dcc1570e6a291");

/// HYPE the system address holds at genesis: every HYPE not yet on the EVM, 10^27 wei.
pub const HYPE_SYSTEM_GENESIS_BALANCE: U256 = U256::from_limbs([0x9fd0803ce8000000, 0x33b2e3c, 0, 0]);

/// Mainnet block 0's hash, as block 1's parent hash gives it; its header isn't published.
pub const MAINNET_GENESIS_HASH: B256 = b256!("d8fcc13b6a195b88b7b2da3722ff6cad767b13a8c1e9ffb1c73aa9d216d895f0");

/// Mainnet blocks below this answer BLOCKHASH with placeholders ([`placeholder_block_hash`]).
pub const BLOCKHASH_PLACEHOLDER_BEFORE: u64 = 243_538;
/// Mainnet's block whose execution starts with CoreWriter's code installed.
pub const CORE_WRITER_BLOCK: u64 = 7_578_300;
/// From this block (both networks) every address from `0x…0800` to the block's highest read
/// precompile is one.
pub const READ_PRECOMPILE_RANGE_FROM: u64 = 8_197_684;

/// The HyperEVM rule sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Rules {
    V1,
    /// The built-in precompiles repriced, MODEXP on Osaka's rules.
    V2,
}

/// A HyperEVM network's rule changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub chain_id: u64,
    /// The first block of rule set V2.
    pub v2_from: u64,
    /// The first block whose small blocks have 3,000,000 gas.
    pub small_gas_3m_from: u64,
}

impl Network {
    pub const MAINNET: Self = Self { chain_id: MAINNET, v2_from: 50_988_232, small_gas_3m_from: 18_024_706 };
    pub const TESTNET: Self = Self { chain_id: TESTNET, v2_from: 69_259_950, small_gas_3m_from: 36_182_865 };

    pub fn by_chain_id(chain_id: u64) -> Option<Self> {
        match chain_id {
            MAINNET => Some(Self::MAINNET),
            TESTNET => Some(Self::TESTNET),
            _ => None,
        }
    }

    pub const fn is_mainnet(&self) -> bool {
        self.chain_id == MAINNET
    }

    pub const fn rules(&self, block: u64) -> Rules {
        if block >= self.v2_from { Rules::V2 } else { Rules::V1 }
    }

    /// Whether the block answers BLOCKHASH with placeholders (mainnet only).
    pub const fn blockhash_placeholders(&self, block: u64) -> bool {
        self.is_mainnet() && block < BLOCKHASH_PLACEHOLDER_BEFORE
    }

    /// The code installed before the block's transactions, if any (on testnet every installation
    /// predates any state a replay starts from).
    pub fn installation(&self, block: u64) -> Option<(Address, Bytes)> {
        (self.is_mainnet() && block == CORE_WRITER_BLOCK).then(|| (CORE_WRITER, code(CORE_WRITER_CODE)))
    }

    /// The account whose changes are discarded after the block's user transaction `index` (mainnet
    /// only).
    pub fn state_patch(&self, block: u64, index: usize) -> Option<Address> {
        if !self.is_mainnet() {
            return None;
        }
        MAINNET_STATE_PATCHES.iter().find(|(b, i, _)| *b == block && *i == index).map(|(_, _, a)| *a)
    }

    /// A small block's gas limit at `block`.
    pub const fn small_block_gas_limit(&self, block: u64) -> u64 {
        if block >= self.small_gas_3m_from { 3_000_000 } else { 2_000_000 }
    }
}

/// A big block's gas limit.
pub const BIG_BLOCK_GAS_LIMIT: u64 = 30_000_000;

/// Mainnet's self-destruct state patches: block, user transaction index, account.
pub const MAINNET_STATE_PATCHES: &[(u64, usize, Address)] = &[
    (1_467_569, 0, address!("33f6fe38c55cb100ce27b3138e5d2d041648364f")),
    (1_467_631, 0, address!("33f6fe38c55cb100ce27b3138e5d2d041648364f")),
    (1_499_313, 2, address!("e27bfc0a812b38927ff646f24af9149f45deb550")),
    (1_499_406, 0, address!("e27bfc0a812b38927ff646f24af9149f45deb550")),
    (1_499_685, 0, address!("fee3932b75a87e86930668a6ab3ed43b404c8a30")),
    (1_514_843, 0, address!("723e5fbbeed025772a91240fd0956a866a41a603")),
    (1_514_936, 0, address!("723e5fbbeed025772a91240fd0956a866a41a603")),
    (1_530_529, 2, address!("a694e8fd8f4a177dd23636d838e9f1fb2138d87a")),
    (1_530_622, 2, address!("a694e8fd8f4a177dd23636d838e9f1fb2138d87a")),
    (1_530_684, 3, address!("a694e8fd8f4a177dd23636d838e9f1fb2138d87a")),
    (1_530_777, 3, address!("a694e8fd8f4a177dd23636d838e9f1fb2138d87a")),
    (1_530_839, 2, address!("692a343fc401a7755f8fc2facf61af426adaf061")),
    (1_530_901, 0, address!("fd9716f16596715ce765dabaee11787870e04b8a")),
    (1_530_994, 3, address!("fd9716f16596715ce765dabaee11787870e04b8a")),
    (1_531_056, 4, address!("dc67c2b8349ca20f58760e08371fc9271e82b5a4")),
    (1_531_149, 0, address!("dc67c2b8349ca20f58760e08371fc9271e82b5a4")),
    (1_531_211, 3, address!("dc67c2b8349ca20f58760e08371fc9271e82b5a4")),
    (1_531_366, 1, address!("9a90a517d27a9e60e454c96fefbbe94ff244ed6f")),
];

/// The placeholder an early mainnet block reads for block `k`: keccak256 of `k`'s decimal digits.
pub fn placeholder_block_hash(k: u64) -> B256 {
    alloy_primitives::keccak256(k.to_string().as_bytes())
}

fn code(hex_code: &str) -> Bytes {
    Bytes::from(hex::decode(hex_code.trim()).expect("embedded code is hex"))
}

/// Mainnet's state before block 1: the HYPE system contract with all HYPE, and WHYPE.
pub fn mainnet_alloc() -> Vec<(Address, GenesisAccount)> {
    let word = |s: &str| B256::from(U256::from_str_radix(s, 16).expect("hex word"));
    let whype_storage = [
        (B256::ZERO, word("5772617070656420485950450000000000000000000000000000000000000018")),
        (B256::with_last_byte(1), word("574859504500000000000000000000000000000000000000000000000000000a")),
        (B256::with_last_byte(2), B256::from(U256::from(18))),
    ];
    vec![
        (
            HYPE_SYSTEM,
            GenesisAccount::default().with_balance(HYPE_SYSTEM_GENESIS_BALANCE).with_code(Some(code(HYPE_SYSTEM_CODE))),
        ),
        (
            WHYPE,
            GenesisAccount::default()
                .with_code(Some(code(WHYPE_CODE)))
                .with_storage(Some(whype_storage.into_iter().collect())),
        ),
    ]
}

/// A chain spec of HyperEVM's Ethereum rules: every fork through Cancun from genesis, nothing
/// after. Mainnet's carries its genesis allocation; its genesis header isn't published, so the
/// spec's own genesis hash isn't mainnet's (a node anchors at [`MAINNET_GENESIS_HASH`]).
pub fn chain_spec(chain_id: u64) -> Arc<ChainSpec> {
    let mut genesis = Genesis::default();
    if chain_id == MAINNET {
        genesis.alloc = mainnet_alloc().into_iter().collect();
    }
    Arc::new(ChainSpecBuilder::default().chain(Chain::from_id(chain_id)).genesis(genesis).cancun_activated().build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_codes_hash_as_expected() {
        assert_eq!(alloy_primitives::keccak256(code(HYPE_SYSTEM_CODE)), HYPE_SYSTEM_CODE_HASH);
        assert_eq!(alloy_primitives::keccak256(code(WHYPE_CODE)), WHYPE_CODE_HASH);
        assert_eq!(alloy_primitives::keccak256(code(CORE_WRITER_CODE)), CORE_WRITER_CODE_HASH);
        assert_eq!(code(HYPE_SYSTEM_CODE).len(), 122);
        assert_eq!(code(WHYPE_CODE).len(), 2_041);
        assert_eq!(code(CORE_WRITER_CODE).len(), 544);
    }

    #[test]
    fn genesis_balance_is_ten_to_the_twenty_seventh() {
        assert_eq!(HYPE_SYSTEM_GENESIS_BALANCE, U256::from(10).pow(U256::from(27)));
    }

    #[test]
    fn placeholders_are_the_keccak_of_the_digits() {
        assert_eq!(placeholder_block_hash(1), b256!("c89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6"));
        assert_eq!(
            placeholder_block_hash(242_990),
            b256!("f85000b88006dc75f813446be7e09a37a2602c18a73a25e643656581afd2fea0")
        );
        assert_eq!(
            placeholder_block_hash(243_537),
            b256!("a472f9feb8c3ae03280c53f313dee1a529c9942828816e02abb51f705d10aea7")
        );
    }

    #[test]
    fn rule_changes_by_block() {
        let m = Network::MAINNET;
        assert_eq!(m.rules(50_988_231), Rules::V1);
        assert_eq!(m.rules(50_988_232), Rules::V2);
        assert_eq!(Network::TESTNET.rules(69_259_950), Rules::V2);
        assert!(m.blockhash_placeholders(243_537) && !m.blockhash_placeholders(243_538));
        assert!(!Network::TESTNET.blockhash_placeholders(1));
        assert_eq!(m.installation(CORE_WRITER_BLOCK).map(|(a, c)| (a, c.len())), Some((CORE_WRITER, 544)));
        assert_eq!(m.installation(CORE_WRITER_BLOCK - 1), None);
        assert_eq!(m.state_patch(1_499_313, 2), Some(address!("e27bfc0a812b38927ff646f24af9149f45deb550")));
        assert_eq!(m.state_patch(1_499_313, 0), None);
        assert_eq!(m.small_block_gas_limit(18_024_705), 2_000_000);
        assert_eq!(m.small_block_gas_limit(18_024_706), 3_000_000);
    }
}
