//! BSC's chains as reth's chain spec: Ethereum's forks where BSC adopted them and BSC's own, by
//! block and by time, over BSC's genesis, with bsc's bootnodes (`params/bootnodes.go`).
//!
//! bsc's fork id (`core/forkid`) counts every fork its chain config names, Ethereum's and BSC's,
//! so reth's fork id over both lists is the one peers check.

use std::fmt::Display;
use std::sync::Arc;

use alloy_consensus::Header;
use alloy_eips::eip1559::BaseFeeParams;
use alloy_eips::eip7840::BlobParams;
use alloy_genesis::Genesis;
use alloy_primitives::{B256, U256};
use reth_chainspec::{
    BaseFeeParamsKind, Chain, ChainHardforks, ChainSpec, DepositContract, EthChainSpec, EthereumHardfork,
    EthereumHardforks, ForkCondition, ForkFilter, ForkId, Hardfork, Hardforks, Head,
};
use reth_network_peers::NodeRecord;
use reth_primitives_traits::SealedHeader;

use crate::chainspec::{Activation, BscChain, BscFork};

/// Mainnet's bootnodes.
pub const MAINNET_BOOTNODES: &[&str] = &[
    "enode://433c8bfdf53a3e2268ccb1b829e47f629793291cbddf0c76ae626da802f90532251fc558e2e0d10d6725e759088439bf1cd4714716b03a259a35d4b2e4acfa7f@52.69.102.73:30311",
    "enode://571bee8fb902a625942f10a770ccf727ae2ba1bab2a2b64e121594a99c9437317f6166a395670a00b7d93647eacafe598b6bbcef15b40b6d1a10243865a3e80f@35.73.84.120:30311",
    "enode://fac42fb0ba082b7d1eebded216db42161163d42e4f52c9e47716946d64468a62da4ba0b1cac0df5e8bf1e5284861d757339751c33d51dfef318be5168803d0b5@18.203.152.54:30311",
    "enode://3063d1c9e1b824cfbb7c7b6abafa34faec6bb4e7e06941d218d760acdd7963b274278c5c3e63914bd6d1b58504c59ec5522c56f883baceb8538674b92da48a96@34.250.32.100:30311",
    "enode://ad78c64a4ade83692488aa42e4c94084516e555d3f340d9802c2bf106a3df8868bc46eae083d2de4018f40e8d9a9952c32a0943cd68855a9bc9fd07aac982a6d@34.204.214.24:30311",
    "enode://5db798deb67df75d073f8e2953dad283148133acb520625ea804c9c4ad09a35f13592a762d8f89056248f3889f6dcc33490c145774ea4ff2966982294909b37a@107.20.191.97:30311",
];

/// Chapel's.
pub const CHAPEL_BOOTNODES: &[&str] = &[
    "enode://0637d1e62026e0c8685b1db0ca1c767c78c95c3fab64abc468d1a64b12ca4b530b46b8f80c915aec96f74f7ffc5999e8ad6d1484476f420f0c10e3d42361914b@52.199.214.252:30311",
    "enode://df1e8eb59e42cad3c4551b2a53e31a7e55a2fdde1287babd1e94b0836550b489ba16c40932e4dacb16cba346bd442c432265a299c4aca63ee7bb0f832b9f45eb@52.51.80.128:30311",
    "enode://ecd664250ca19b1074dcfbfb48576a487cc18d052064222a363adacd2650f8e08fb3db9de7a7aecb48afa410eaeb3285e92e516ead01fb62598553aed91ee15e@3.209.122.123:30311",
    "enode://665cf77ca26a8421cfe61a52ac312958308d4912e78ce8e0f61d6902e4494d4cc38f9b0dd1b23a427a7a5734e27e5d9729231426b06bb9c73b56a142f83f6b68@52.72.123.113:30311",
];

/// (BSC's forks named as Ethereum's are told apart from them: reth keys forks by name.)
impl Hardfork for BscFork {
    fn name(&self) -> &'static str {
        use BscFork::*;
        match self {
            Ramanujan => "Ramanujan",
            Niels => "Niels",
            MirrorSync => "MirrorSync",
            Bruno => "Bruno",
            Euler => "Euler",
            Nano => "Nano",
            Moran => "Moran",
            Gibbs => "Gibbs",
            Planck => "Planck",
            Luban => "Luban",
            Plato => "Plato",
            Berlin => "BscBerlin",
            London => "BscLondon",
            Hertz => "Hertz",
            HertzFix => "HertzFix",
            Shanghai => "BscShanghai",
            Kepler => "Kepler",
            Feynman => "Feynman",
            FeynmanFix => "FeynmanFix",
            Cancun => "BscCancun",
            Haber => "Haber",
            Tycho => "Tycho",
            HaberFix => "HaberFix",
            Bohr => "Bohr",
            Prague => "BscPrague",
            Pascal => "Pascal",
            Lorentz => "Lorentz",
            Maxwell => "Maxwell",
            Fermi => "Fermi",
            Osaka => "BscOsaka",
            Mendel => "Mendel",
            Pasteur => "Pasteur",
            Jenner => "Jenner",
        }
    }
}

fn condition(activation: Activation) -> ForkCondition {
    match activation {
        Activation::Block(number) => ForkCondition::Block(number),
        Activation::Time(time) => ForkCondition::Timestamp(time),
    }
}

/// Ethereum's forks as BSC adopted them: everything to Muir Glacier at genesis, then Berlin,
/// London, Shanghai, Cancun, Prague and Osaka with BSC's forks of those names.
fn ethereum_forks(chain: &BscChain) -> Vec<(EthereumHardfork, ForkCondition)> {
    use EthereumHardfork as E;
    let at = |fork| chain.activation(fork).map(condition).unwrap_or(ForkCondition::Never);
    let mut forks: Vec<_> = [
        E::Frontier,
        E::Homestead,
        E::Tangerine,
        E::SpuriousDragon,
        E::Byzantium,
        E::Constantinople,
        E::Petersburg,
        E::Istanbul,
        E::MuirGlacier,
    ]
    .into_iter()
    .map(|fork| (fork, ForkCondition::Block(0)))
    .collect();
    forks.extend([
        (E::Berlin, at(BscFork::Berlin)),
        (E::London, at(BscFork::London)),
        (E::Shanghai, at(BscFork::Shanghai)),
        (E::Cancun, at(BscFork::Cancun)),
        (E::Prague, at(BscFork::Prague)),
        (E::Osaka, at(BscFork::Osaka)),
    ]);
    forks
}

/// A BSC chain's spec.
#[derive(Clone, Debug)]
pub struct BscChainSpec {
    pub inner: ChainSpec,
    pub bsc: Arc<BscChain>,
    pub bootnodes: Vec<NodeRecord>,
}

impl BscChainSpec {
    pub fn new(bsc: BscChain, bootnodes: &[&str]) -> Self {
        let mut list: Vec<(Box<dyn Hardfork>, ForkCondition)> =
            ethereum_forks(&bsc).into_iter().map(|(fork, at)| (Box::new(fork) as Box<dyn Hardfork>, at)).collect();
        list.extend(bsc.forks().iter().map(|(fork, at)| (Box::new(*fork) as Box<dyn Hardfork>, condition(*at))));
        // reth's fork id walks the forks in order (skipping repeats only when consecutive): by
        // block, then by time, ascending, as bsc's `gatherForks` sorts them.
        list.sort_by_key(|(_, at)| match at {
            ForkCondition::Block(number) => (0, *number),
            ForkCondition::Timestamp(time) => (1, *time),
            _ => (2, 0),
        });
        let hardforks = ChainHardforks::new(list);
        let header = reth_chainspec::make_genesis_header(&bsc.genesis, &hardforks);
        let inner = ChainSpec {
            chain: Chain::from_id(bsc.chain_id),
            genesis: bsc.genesis.clone(),
            genesis_header: SealedHeader::new(header, bsc.genesis_hash),
            paris_block_and_final_difficulty: None,
            hardforks,
            deposit_contract: None,
            // bsc's base fee is a constant zero-target rule ([`crate::consensus`]); reth reads
            // these only to build blocks, which megarpc doesn't.
            base_fee_params: BaseFeeParamsKind::Constant(BaseFeeParams::new(1, 1)),
            prune_delete_limit: 3_500,
            blob_params: Default::default(),
        };
        let bootnodes = bootnodes.iter().filter_map(|b| b.parse().ok()).collect();
        Self { inner, bsc: Arc::new(bsc), bootnodes }
    }

    pub fn mainnet() -> Self {
        Self::new(BscChain::mainnet(), MAINNET_BOOTNODES)
    }

    pub fn chapel() -> Self {
        Self::new(BscChain::chapel(), CHAPEL_BOOTNODES)
    }

    /// The chain with this id, if megarpc knows it.
    pub fn for_chain(chain_id: u64) -> Option<Arc<Self>> {
        match chain_id {
            crate::chainspec::BSC_MAINNET => Some(Arc::new(Self::mainnet())),
            crate::chainspec::BSC_CHAPEL => Some(Arc::new(Self::chapel())),
            _ => None,
        }
    }
}

impl EthChainSpec for BscChainSpec {
    type Header = Header;

    fn chain(&self) -> Chain {
        self.inner.chain()
    }

    fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams {
        self.inner.base_fee_params_at_timestamp(timestamp)
    }

    /// BSC kept Cancun's blob parameters through Prague (it never adopted EIP-7691).
    fn blob_params_at_timestamp(&self, timestamp: u64) -> Option<BlobParams> {
        self.inner.is_cancun_active_at_timestamp(timestamp).then(BlobParams::cancun)
    }

    fn deposit_contract(&self) -> Option<&DepositContract> {
        None
    }

    fn genesis_hash(&self) -> B256 {
        self.inner.genesis_hash()
    }

    fn prune_delete_limit(&self) -> usize {
        self.inner.prune_delete_limit
    }

    fn display_hardforks(&self) -> Box<dyn Display> {
        EthChainSpec::display_hardforks(&self.inner)
    }

    fn genesis_header(&self) -> &Header {
        self.inner.genesis_header()
    }

    fn genesis(&self) -> &Genesis {
        self.inner.genesis()
    }

    fn bootnodes(&self) -> Option<Vec<NodeRecord>> {
        (!self.bootnodes.is_empty()).then(|| self.bootnodes.clone())
    }

    fn final_paris_total_difficulty(&self) -> Option<U256> {
        None
    }
}

impl Hardforks for BscChainSpec {
    fn fork<H: Hardfork>(&self, fork: H) -> ForkCondition {
        self.inner.fork(fork)
    }

    fn forks_iter(&self) -> impl Iterator<Item = (&dyn Hardfork, ForkCondition)> {
        self.inner.forks_iter()
    }

    fn fork_id(&self, head: &Head) -> ForkId {
        self.inner.fork_id(head)
    }

    fn latest_fork_id(&self) -> ForkId {
        self.inner.latest_fork_id()
    }

    fn fork_filter(&self, head: Head) -> ForkFilter {
        self.inner.fork_filter(head)
    }
}

impl EthereumHardforks for BscChainSpec {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.inner.ethereum_fork_activation(fork)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// reth-bsc's vector: at Maxwell, the fork id bsc's peers send.
    #[test]
    fn fork_ids_are_bscs() {
        let spec = BscChainSpec::mainnet();
        let id = spec.fork_id(&Head { number: 40_000_000, timestamp: 1_751_250_600, ..Default::default() });
        assert_eq!(id, ForkId { hash: reth_chainspec::ForkHash([0x09, 0x8d, 0x24, 0xac]), next: 1_768_357_800 });
        assert_eq!(spec.genesis_hash(), spec.bsc.genesis_hash);
        assert_eq!(spec.bootnodes().unwrap().len(), 6);
        assert_eq!(BscChainSpec::chapel().bootnodes().unwrap().len(), 4);
        // Jenner's the next fork after Pasteur.
        let id = spec.fork_id(&Head { number: 70_000_000, timestamp: 1_790_000_000, ..Default::default() });
        assert_eq!(id.next, 1_796_697_000);
    }

    #[test]
    fn ethereum_forks_follow_bscs() {
        let spec = BscChainSpec::mainnet();
        assert!(spec.is_london_active_at_block(31_302_048));
        assert!(!spec.is_london_active_at_block(31_302_047));
        assert!(spec.is_cancun_active_at_timestamp(1_718_863_500));
        assert!(!spec.is_paris_active_at_block(80_000_000));
        assert_eq!(spec.blob_params_at_timestamp(1_800_000_000), Some(BlobParams::cancun()));
    }
}
