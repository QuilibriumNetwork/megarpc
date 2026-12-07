//! Polygon PoS's chains as Bor (0xPolygon/bor, LGPL-3.0) defines them: `params/config.go`'s
//! `BorMainnetChainConfig` and `AmoyChainConfig`, and `core/genesis.go`'s genesis blocks with
//! their allocations (`core/allocs/*.json`, copied unchanged into `genesis/`; the configs'
//! `BlockAlloc` code swaps are in `genesis/block_alloc_*.json`, extracted unchanged).
//!
//! Polygon runs Ethereum's forks by block number (Shanghai, Cancun and Prague too), and Bor's
//! own forks after them, each at a block.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use alloy_consensus::Header;
use alloy_genesis::{ChainConfig, Genesis, GenesisAccount};
use alloy_primitives::{Address, B256, Bytes, U256, address, b256};
use eyre::WrapErr;
use reth_chainspec::{ChainHardforks, EthereumHardfork, ForkCondition, Hardfork, make_genesis_header};
use serde::Deserialize;

/// Bor's own forks (`BorConfig`'s `*Block` fields), in activation order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BorFork {
    Jaipur,
    Delhi,
    Indore,
    Ahmedabad,
    Bhilai,
    Rio,
    Madhugiri,
    MadhugiriPro,
    Dandeli,
    Lisovo,
    LisovoPro,
    Giugliano,
    Chicago,
    Valencia,
    Austin,
    Hampi,
    Uburu,
}

/// A value Bor changes at blocks (its `map[string]T` parameters).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ByBlock<T>(pub BTreeMap<u64, T>);

impl<T: Clone> ByBlock<T> {
    /// The value in force at `block`, as Bor's `borKeyValueConfigHelper` reads it: that of the
    /// last key at or below `block`, and (Bor's quirk) the last key's below the first.
    pub fn at(&self, block: u64) -> Option<T> {
        self.0.range(..=block).next_back().or_else(|| self.0.iter().next_back()).map(|(_, v)| v.clone())
    }
}

fn by_block<T: Clone>(items: &[(u64, T)]) -> ByBlock<T> {
    ByBlock(items.iter().cloned().collect())
}

/// An account whose code a block replaces (Bor's `BlockAlloc`): its code is set, and its balance
/// too if it has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeChange {
    pub address: Address,
    pub code: Bytes,
    pub balance: U256,
}

/// A Polygon chain: its id, genesis, Ethereum forks by block, Bor's forks and parameters.
#[derive(Clone, Debug)]
pub struct PolygonChain {
    pub chain_id: u64,
    pub genesis: Genesis,
    pub genesis_hash: B256,
    /// Ethereum's forks, at blocks.
    pub eth_forks: Vec<(EthereumHardfork, u64)>,
    pub bor_forks: BTreeMap<BorFork, u64>,
    /// Seconds between blocks.
    pub period: ByBlock<u64>,
    pub producer_delay: ByBlock<u64>,
    /// Blocks per sprint.
    pub sprint: ByBlock<u64>,
    pub backup_multiplier: ByBlock<u64>,
    pub validator_contract: Address,
    pub state_receiver_contract: Address,
    /// Seconds before a block's time that state-sync events must be from (from Indore).
    pub state_sync_delay: ByBlock<u64>,
    /// Blocks committing at most this many state-sync events.
    pub state_sync_records: BTreeMap<u64, usize>,
    /// Block ranges committing at most this many state-sync events.
    pub state_sync_records_in_range: Vec<(RangeInclusive<u64>, usize)>,
    /// Block ranges whose signers are these validators, whatever their span says.
    pub validator_set_in_range: Vec<(RangeInclusive<u64>, Vec<Address>)>,
    /// Blocks whose header's validator bytes aren't checked against the span's.
    pub skip_validator_byte_check: Vec<u64>,
    /// Where the base fee goes, from London on.
    pub burnt_contract: ByBlock<Address>,
    /// The fee recipient from Rio on (before, the block's signer); zero means the signer.
    pub coinbase: ByBlock<Address>,
    /// Contract code replaced at blocks.
    pub code_changes: BTreeMap<u64, Vec<CodeChange>>,
}

impl PolygonChain {
    pub fn is_active(&self, fork: BorFork, block: u64) -> bool {
        self.bor_forks.get(&fork).is_some_and(|b| block >= *b)
    }

    pub fn is_eth_active(&self, fork: EthereumHardfork, block: u64) -> bool {
        self.eth_forks.iter().any(|(f, b)| *f == fork && block >= *b)
    }

    /// Whether `block` starts a sprint (where Bor's span and state-sync commits happen).
    pub fn is_sprint_start(&self, block: u64) -> bool {
        self.sprint.at(block).is_some_and(|sprint| block.is_multiple_of(sprint))
    }

    /// At most how many state-sync events `block` commits, if limited (Bor's overrides; a range's
    /// limit wins over a block's).
    pub fn state_sync_limit(&self, block: u64) -> Option<usize> {
        let in_range = self.state_sync_records_in_range.iter().find(|(r, _)| r.contains(&block)).map(|(_, n)| *n);
        in_range.or_else(|| self.state_sync_records.get(&block).copied())
    }

    /// Ethereum's forks as reth's chain spec takes them.
    pub fn hardforks(&self) -> ChainHardforks {
        let forks: Vec<(Box<dyn Hardfork>, ForkCondition)> =
            self.eth_forks.iter().map(|(f, b)| (Box::new(*f) as Box<dyn Hardfork>, ForkCondition::Block(*b))).collect();
        ChainHardforks::new(forks)
    }

    /// The genesis header, as Bor makes it.
    pub fn genesis_header(&self) -> Header {
        make_genesis_header(&self.genesis, &self.hardforks())
    }
}

/// An allocation file: addresses (without `0x`) to accounts.
fn alloc(json: &str) -> eyre::Result<BTreeMap<Address, GenesisAccount>> {
    let raw: BTreeMap<String, GenesisAccount> = serde_json::from_str(json).wrap_err("a genesis allocation")?;
    raw.into_iter().map(|(k, v)| Ok((k.parse::<Address>().wrap_err_with(|| format!("address {k}"))?, v))).collect()
}

/// A `BlockAlloc` file: blocks to the accounts whose code they replace.
fn code_changes(json: &str) -> eyre::Result<BTreeMap<u64, Vec<CodeChange>>> {
    #[derive(Deserialize)]
    struct Account {
        balance: U256,
        code: Bytes,
    }
    let raw: BTreeMap<String, BTreeMap<Address, Account>> =
        serde_json::from_str(json).wrap_err("a block allocation")?;
    raw.into_iter()
        .map(|(block, accounts)| {
            let block = block.parse::<u64>().wrap_err_with(|| format!("block {block}"))?;
            let changes = accounts
                .into_iter()
                .map(|(address, a)| CodeChange { address, code: a.code, balance: a.balance })
                .collect();
            Ok((block, changes))
        })
        .collect()
}

fn genesis(chain_id: u64, timestamp: u64, alloc_json: &str) -> eyre::Result<Genesis> {
    Ok(Genesis {
        config: ChainConfig { chain_id, ..Default::default() },
        nonce: 0,
        timestamp,
        gas_limit: 10_000_000,
        difficulty: U256::from(1),
        mix_hash: B256::ZERO,
        coinbase: Address::ZERO,
        extra_data: Bytes::new(),
        alloc: alloc(alloc_json)?,
        ..Default::default()
    })
}

const VALIDATOR_CONTRACT: Address = address!("0x0000000000000000000000000000000000001000");
const STATE_RECEIVER_CONTRACT: Address = address!("0x0000000000000000000000000000000000001001");
/// The fee recipient both chains use from Rio.
const RIO_COINBASE: Address = address!("0x7Ee41D8A25641000661B1EF5E6AE8A00400466B0");

/// Polygon PoS mainnet (chain 137): `BorMainnetChainConfig`.
pub fn mainnet() -> eyre::Result<PolygonChain> {
    use BorFork::*;
    use EthereumHardfork::*;
    let mut eth_forks = [Frontier, Homestead, Tangerine, SpuriousDragon, Byzantium, Constantinople, Petersburg]
        .map(|f| (f, 0))
        .to_vec();
    eth_forks.extend([
        (Istanbul, 3_395_000),
        (MuirGlacier, 3_395_000),
        (Berlin, 14_750_000),
        (London, 23_850_000),
        (Shanghai, 50_523_000),
        (Cancun, 54_876_000),
        (Prague, 73_440_256),
    ]);
    let bor_forks = [
        (Jaipur, 23_850_000),
        (Delhi, 38_189_056),
        (Indore, 44_934_656),
        (Ahmedabad, 62_278_656),
        (Bhilai, 73_440_256),
        (Rio, 77_414_656),
        (Madhugiri, 80_084_800),
        (MadhugiriPro, 80_084_800),
        (Dandeli, 81_424_000),
        (Lisovo, 83_756_500),
        (LisovoPro, 83_756_500),
        (Giugliano, 85_268_500),
        (Chicago, 87_218_600),
        (Valencia, 89_531_000),
        (Austin, 91_949_700),
        (Uburu, 96_787_900),
    ]
    .into_iter()
    .collect();
    Ok(PolygonChain {
        chain_id: 137,
        genesis: genesis(137, 1_590_824_836, include_str!("genesis/bor_mainnet.json"))?,
        genesis_hash: b256!("a9c28ce2141b56c474f1dc504bee9b01eb1bd7d1a507580d5519d4437a97de1b"),
        eth_forks,
        bor_forks,
        period: by_block(&[(0, 2), (80_084_800, 1)]),
        producer_delay: by_block(&[(0, 6), (38_189_056, 4)]),
        sprint: by_block(&[(0, 64), (38_189_056, 16)]),
        backup_multiplier: by_block(&[(0, 2)]),
        validator_contract: VALIDATOR_CONTRACT,
        state_receiver_contract: STATE_RECEIVER_CONTRACT,
        state_sync_delay: by_block(&[(44_934_656, 128)]),
        state_sync_records: [
            (14_949_120, 8),
            (14_949_184, 0),
            (14_953_472, 0),
            (14_953_536, 5),
            (14_953_600, 0),
            (14_953_664, 0),
            (14_953_728, 0),
            (14_953_792, 0),
            (14_953_856, 0),
        ]
        .into_iter()
        .collect(),
        state_sync_records_in_range: vec![(73_812_433..=73_826_700, 0), (81_556_977..=81_558_799, 0)],
        validator_set_in_range: vec![(
            80_440_819..=80_440_834,
            vec![address!("0x41018795fA95783117242244303fd7e26e964eE8")],
        )],
        skip_validator_byte_check: Vec::new(),
        burnt_contract: by_block(&[
            (23_850_000, address!("0x70bca57f4579f58670ab2d18ef16e02c17553c38")),
            (50_523_000, address!("0x7A8ed27F4C30512326878652d20fC85727401854")),
            (83_756_500, address!("0x3ef57def668054dd750bd260526105c4eeef104f")),
        ]),
        coinbase: by_block(&[(0, Address::ZERO), (77_414_656, RIO_COINBASE)]),
        code_changes: code_changes(include_str!("genesis/block_alloc_mainnet.json"))?,
    })
}

/// Polygon's Amoy testnet (chain 80002): `AmoyChainConfig`.
pub fn amoy() -> eyre::Result<PolygonChain> {
    use BorFork::*;
    use EthereumHardfork::*;
    let mut eth_forks =
        [Frontier, Homestead, Tangerine, SpuriousDragon, Byzantium, Constantinople, Petersburg, Istanbul, MuirGlacier]
            .map(|f| (f, 0))
            .to_vec();
    eth_forks.extend([(Berlin, 0), (London, 73_100), (Shanghai, 73_100), (Cancun, 5_423_600), (Prague, 22_765_056)]);
    let bor_forks = [
        (Jaipur, 73_100),
        (Delhi, 73_100),
        (Indore, 73_100),
        (Ahmedabad, 11_865_856),
        (Bhilai, 22_765_056),
        (Rio, 26_272_256),
        (Madhugiri, 28_899_616),
        (MadhugiriPro, 29_287_400),
        (Dandeli, 31_890_000),
        (Lisovo, 33_634_700),
        (LisovoPro, 34_062_000),
        (Giugliano, 35_573_500),
        (Chicago, 38_358_000),
        (Valencia, 40_776_000),
        (Austin, 44_120_000),
        (Uburu, 51_978_200),
    ]
    .into_iter()
    .collect();
    Ok(PolygonChain {
        chain_id: 80_002,
        genesis: genesis(80_002, 1_700_225_065, include_str!("genesis/amoy.json"))?,
        genesis_hash: b256!("7202b2b53c5a0836e773e319d18922cc756dd67432f9a1f65352b61f4406c697"),
        eth_forks,
        bor_forks,
        period: by_block(&[(0, 2), (28_899_616, 1)]),
        producer_delay: by_block(&[(0, 4)]),
        sprint: by_block(&[(0, 16)]),
        backup_multiplier: by_block(&[(0, 2)]),
        validator_contract: VALIDATOR_CONTRACT,
        state_receiver_contract: STATE_RECEIVER_CONTRACT,
        state_sync_delay: by_block(&[(0, 128)]),
        state_sync_records: BTreeMap::new(),
        state_sync_records_in_range: vec![(23_184_305..=23_220_127, 0)],
        validator_set_in_range: Vec::new(),
        skip_validator_byte_check: vec![26_160_367, 26_161_087, 26_171_567, 26_173_743, 26_175_647],
        burnt_contract: by_block(&[
            (0, address!("0x000000000000000000000000000000000000dead")),
            (73_100, address!("0xeCDD77cE6f146cCf5dab707941d318Bd50eeD2C9")),
        ]),
        coinbase: by_block(&[(0, Address::ZERO), (26_272_256, RIO_COINBASE)]),
        code_changes: code_changes(include_str!("genesis/block_alloc_amoy.json"))?,
    })
}

/// The chain with this id, if megarpc knows it.
pub fn by_id(chain_id: u64) -> eyre::Result<Option<PolygonChain>> {
    Ok(match chain_id {
        137 => Some(mainnet()?),
        80_002 => Some(amoy()?),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mainnet_genesis_is_polygons() {
        let chain = mainnet().unwrap();
        assert_eq!(chain.genesis.alloc.len(), 10);
        assert_eq!(chain.genesis_header().hash_slow(), chain.genesis_hash);
        assert_eq!(chain.sprint.at(38_189_055), Some(64));
        assert_eq!(chain.sprint.at(38_189_056), Some(16));
        assert!(chain.is_sprint_start(38_189_056) && !chain.is_sprint_start(38_189_064 - 4));
        // Bor reads below a parameter's first block as its last value.
        assert_eq!(chain.burnt_contract.at(23_849_999), Some(address!("0x3ef57def668054dd750bd260526105c4eeef104f")));
        assert_eq!(chain.burnt_contract.at(60_000_000), Some(address!("0x7A8ed27F4C30512326878652d20fC85727401854")));
        assert_eq!(chain.coinbase.at(77_414_655), Some(Address::ZERO));
        assert_eq!(chain.coinbase.at(77_414_656), Some(RIO_COINBASE));
        assert!(chain.is_active(BorFork::Austin, 91_949_700) && !chain.is_active(BorFork::Austin, 91_949_699));
        assert!(!chain.is_active(BorFork::Hampi, u64::MAX));
        assert_eq!(chain.state_sync_limit(14_949_120), Some(8));
        assert_eq!(chain.state_sync_limit(73_812_433), Some(0));
        assert_eq!(chain.state_sync_limit(73_826_701), None);
        let changes: Vec<_> = chain.code_changes.iter().map(|(b, c)| (*b, c.len())).collect();
        assert_eq!(changes, [(22_156_660, 1), (50_523_000, 1), (62_278_656, 3), (96_787_900, 1)]);
    }

    #[test]
    fn the_amoy_genesis_is_polygons() {
        let chain = amoy().unwrap();
        assert_eq!(chain.genesis_header().hash_slow(), chain.genesis_hash);
        assert_eq!(chain.code_changes.keys().copied().collect::<Vec<_>>(), [11_865_856, 12_121_856, 51_978_200]);
    }
}
