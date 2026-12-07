//! BNB Smart Chain's chains: their genesis and fork schedules (reth-bsc v0.1.4-hotfix's
//! `hardforks/bsc.rs` and `chainspec/`, MIT, which follow bsc's `params/config.go`).

use alloy_genesis::Genesis;
use alloy_primitives::{B256, b256};

/// BNB Smart Chain's forks, in their order (Ethereum's forks included where BSC adopted them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BscFork {
    Ramanujan,
    Niels,
    MirrorSync,
    Bruno,
    Euler,
    Nano,
    Moran,
    Gibbs,
    Planck,
    Luban,
    Plato,
    Berlin,
    London,
    Hertz,
    HertzFix,
    Shanghai,
    Kepler,
    Feynman,
    FeynmanFix,
    Cancun,
    Haber,
    Tycho,
    HaberFix,
    Bohr,
    Prague,
    Pascal,
    Lorentz,
    Maxwell,
    Fermi,
    Osaka,
    Mendel,
    Pasteur,
    Jenner,
}

/// When a fork activates: from a block, or from a block time (Unix seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation {
    Block(u64),
    Time(u64),
}

/// A BSC chain.
#[derive(Clone, Debug)]
pub struct BscChain {
    pub chain_id: u64,
    pub name: &'static str,
    pub genesis: Genesis,
    pub genesis_hash: B256,
    forks: Vec<(BscFork, Activation)>,
    /// The directory of the chain's system contract bytecodes (`system_contracts/<fork>/<dir>`).
    pub contracts_dir: &'static str,
}

/// BNB Smart Chain mainnet.
pub const BSC_MAINNET: u64 = 56;
/// Chapel, BSC's testnet.
pub const BSC_CHAPEL: u64 = 97;

impl BscChain {
    pub fn mainnet() -> Self {
        use Activation::*;
        use BscFork::*;
        Self {
            chain_id: BSC_MAINNET,
            name: "bsc",
            genesis: serde_json::from_str(include_str!("genesis/mainnet.json")).expect("the genesis parses"),
            genesis_hash: b256!("0x0d21840abff46b96c84b2ac9e10e4f5cdaeb5693cb665db62a2f3b02d2d57b5b"),
            forks: vec![
                (Ramanujan, Block(0)),
                (Niels, Block(0)),
                (MirrorSync, Block(5_184_000)),
                (Bruno, Block(13_082_000)),
                (Euler, Block(18_907_621)),
                (Nano, Block(21_962_149)),
                (Moran, Block(22_107_423)),
                (Gibbs, Block(23_846_001)),
                (Planck, Block(27_281_024)),
                (Luban, Block(29_020_050)),
                (Plato, Block(30_720_096)),
                (Berlin, Block(31_302_048)),
                (London, Block(31_302_048)),
                (Hertz, Block(31_302_048)),
                (HertzFix, Block(34_140_700)),
                (Shanghai, Time(1_705_996_800)),
                (Kepler, Time(1_705_996_800)),
                (Feynman, Time(1_713_419_340)),
                (FeynmanFix, Time(1_713_419_340)),
                (Cancun, Time(1_718_863_500)),
                (Haber, Time(1_718_863_500)),
                (Tycho, Time(1_718_863_500)),
                (HaberFix, Time(1_727_316_120)),
                (Bohr, Time(1_727_317_200)),
                (Prague, Time(1_742_436_600)),
                (Pascal, Time(1_742_436_600)),
                (Lorentz, Time(1_745_903_100)),
                (Maxwell, Time(1_751_250_600)),
                (Fermi, Time(1_768_357_800)),
                (Osaka, Time(1_777_343_400)),
                (Mendel, Time(1_777_343_400)),
                (Pasteur, Time(1_787_625_000)),
                (Jenner, Time(1_796_697_000)),
            ],
            contracts_dir: "mainnet",
        }
    }

    pub fn chapel() -> Self {
        use Activation::*;
        use BscFork::*;
        Self {
            chain_id: BSC_CHAPEL,
            name: "chapel",
            genesis: serde_json::from_str(include_str!("genesis/chapel.json")).expect("the genesis parses"),
            genesis_hash: b256!("0x6d3c66c5357ec91d5c43af47e234a939b22557cbb552dc45bebbceeed90fbe34"),
            forks: vec![
                (Ramanujan, Block(1_010_000)),
                (Niels, Block(1_014_369)),
                (MirrorSync, Block(5_582_500)),
                (Bruno, Block(13_837_000)),
                (Euler, Block(19_203_503)),
                (Gibbs, Block(22_800_220)),
                (Nano, Block(23_482_428)),
                (Moran, Block(23_603_940)),
                (Planck, Block(28_196_022)),
                (Luban, Block(29_295_050)),
                (Plato, Block(29_861_024)),
                (Berlin, Block(31_103_030)),
                (London, Block(31_103_030)),
                (Hertz, Block(31_103_030)),
                (HertzFix, Block(35_682_300)),
                (Shanghai, Time(1_702_972_800)),
                (Kepler, Time(1_702_972_800)),
                (Feynman, Time(1_710_136_800)),
                (FeynmanFix, Time(1_711_342_800)),
                (Cancun, Time(1_713_330_442)),
                (Tycho, Time(1_713_330_442)),
                (Haber, Time(1_716_962_820)),
                (HaberFix, Time(1_719_986_788)),
                (Bohr, Time(1_724_116_996)),
                (Prague, Time(1_740_452_880)),
                (Pascal, Time(1_740_452_880)),
                (Lorentz, Time(1_744_097_580)),
                (Maxwell, Time(1_748_243_100)),
                (Fermi, Time(1_762_741_500)),
                (Osaka, Time(1_774_319_400)),
                (Mendel, Time(1_774_319_400)),
                (Pasteur, Time(1_784_601_000)),
                (Jenner, Time(1_793_241_000)),
            ],
            contracts_dir: "chapel",
        }
    }

    pub fn for_chain(chain_id: u64) -> Option<Self> {
        match chain_id {
            BSC_MAINNET => Some(Self::mainnet()),
            BSC_CHAPEL => Some(Self::chapel()),
            _ => None,
        }
    }

    pub fn activation(&self, fork: BscFork) -> Option<Activation> {
        self.forks.iter().find(|(f, _)| *f == fork).map(|(_, a)| *a)
    }

    /// Whether `fork` is active in the block `number` made at `timestamp`.
    pub fn is_active(&self, fork: BscFork, number: u64, timestamp: u64) -> bool {
        match self.activation(fork) {
            Some(Activation::Block(at)) => number >= at,
            Some(Activation::Time(at)) => timestamp >= at,
            None => false,
        }
    }

    /// Whether `fork` activates with block `number` (made at `timestamp`, its parent at
    /// `parent_timestamp`): active in it and not in its parent.
    pub fn transitions_at(&self, fork: BscFork, number: u64, timestamp: u64, parent_timestamp: u64) -> bool {
        match self.activation(fork) {
            Some(Activation::Block(at)) => number == at,
            Some(Activation::Time(at)) => timestamp >= at && parent_timestamp < at,
            None => false,
        }
    }

    /// The forks, in order.
    pub fn forks(&self) -> &[(BscFork, Activation)] {
        &self.forks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_hashes_to_the_chains() {
        for chain in [BscChain::mainnet(), BscChain::chapel()] {
            let header = reth_chainspec::make_genesis_header(&chain.genesis, &reth_chainspec::ChainHardforks::default());
            assert_eq!(header.hash_slow(), chain.genesis_hash, "{}", chain.name);
        }
    }

    #[test]
    fn forks_activate_by_block_or_time() {
        let chain = BscChain::mainnet();
        assert!(!chain.is_active(BscFork::Bruno, 13_081_999, 0));
        assert!(chain.is_active(BscFork::Bruno, 13_082_000, 0));
        assert!(chain.transitions_at(BscFork::Feynman, 1, 1_713_419_341, 1_713_419_338));
        assert!(!chain.transitions_at(BscFork::Feynman, 1, 1_713_419_343, 1_713_419_341));
    }
}
