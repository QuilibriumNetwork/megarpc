//! Arbitrum's chain specs for reth. Arbitrum One's history before Nitro (Classic) ran on the AVM
//! and isn't executed: reth's genesis is an empty block 0, the blocks below Nitro's genesis are
//! placeholders, and Nitro's genesis (block 22,207,817) carries the state imported from Arbitrum's
//! snapshot (`genesis.rs`). Ethereum's forks are all London's from the start; later ones come
//! with ArbOS versions, not blocks.

use std::fmt::Display;
use std::sync::Arc;

use alloy_consensus::Header;
use alloy_eips::eip1559::BaseFeeParams;
use alloy_eips::eip7840::BlobParams;
use alloy_genesis::Genesis;
use alloy_primitives::{B256, U256};
use reth_chainspec::{
    BaseFeeParamsKind, Chain, ChainHardforks, ChainSpec, DepositContract, EthChainSpec, EthereumHardfork,
    EthereumHardforks, ForkCondition, ForkFilter, ForkId, Hardfork, Hardforks, Head, make_genesis_header,
};
use reth_network_peers::NodeRecord;
use reth_primitives_traits::SealedHeader;

pub const ARBITRUM_ONE: u64 = 42_161;

/// Nitro's genesis on Arbitrum One: the first block executed, with the state Classic left.
pub const NITRO_GENESIS_BLOCK: u64 = 22_207_817;

const NITRO_GENESIS_HEADER: &str = include_str!("../testdata/header-0x152dd49.json");

/// London and everything before it, from block 0.
fn london_hardforks() -> ChainHardforks {
    use EthereumHardfork::*;
    let forks = [
        Frontier,
        Homestead,
        Tangerine,
        SpuriousDragon,
        Byzantium,
        Constantinople,
        Petersburg,
        Istanbul,
        MuirGlacier,
        Berlin,
        London,
    ];
    ChainHardforks::new(
        forks.into_iter().map(|f| (Box::new(f) as Box<dyn Hardfork>, ForkCondition::Block(0))).collect(),
    )
}

fn rpc_header(json: &str) -> SealedHeader<Header> {
    #[derive(serde::Deserialize)]
    struct RpcHeader {
        hash: B256,
        #[serde(flatten)]
        header: Header,
    }
    let RpcHeader { hash, header } = serde_json::from_str(json).expect("an embedded header");
    debug_assert_eq!(header.hash_slow(), hash);
    SealedHeader::new(header, hash)
}

#[derive(Clone, Debug)]
pub struct ArbChainSpec {
    pub inner: ChainSpec,
    pub chain_id: u64,
    /// The first block executed: its state is imported, not computed. `None` when it's reth's
    /// genesis (a chain born on Nitro).
    pub nitro_genesis: Option<SealedHeader<Header>>,
}

impl ArbChainSpec {
    fn new(
        chain_id: u64,
        genesis: Genesis,
        genesis_header: Header,
        nitro_genesis: Option<SealedHeader<Header>>,
    ) -> Self {
        let hash = genesis_header.hash_slow();
        let inner = ChainSpec {
            chain: Chain::from_id(chain_id),
            genesis,
            genesis_header: SealedHeader::new(genesis_header, hash),
            paris_block_and_final_difficulty: None,
            hardforks: london_hardforks(),
            deposit_contract: None,
            // ArbOS prices L2 gas itself; reth reads these only to build blocks, which it doesn't.
            base_fee_params: BaseFeeParamsKind::Constant(BaseFeeParams::ethereum()),
            prune_delete_limit: 10_000,
            blob_params: Default::default(),
        };
        Self { inner, chain_id, nitro_genesis }
    }

    /// Arbitrum One: an empty block 0, Nitro's genesis at block 22,207,817.
    pub fn mainnet() -> Self {
        let genesis = Genesis {
            config: alloy_genesis::ChainConfig { chain_id: ARBITRUM_ONE, ..Default::default() },
            gas_limit: 0x112a_8800,
            ..Default::default()
        };
        let header = make_genesis_header(&genesis, &london_hardforks());
        let nitro = rpc_header(NITRO_GENESIS_HEADER);
        Self::new(ARBITRUM_ONE, genesis, header, Some(nitro))
    }

    /// A chain born on Nitro, its genesis `header` (Nitro's `MakeGenesisBlock`) with `genesis`'s
    /// accounts.
    pub fn nitro_born(chain_id: u64, genesis: Genesis, header: Header) -> Self {
        Self::new(chain_id, genesis, header, None)
    }

    pub fn for_chain(chain_id: u64) -> Option<Arc<Self>> {
        match chain_id {
            ARBITRUM_ONE => Some(Arc::new(Self::mainnet())),
            crate::genesis::DEV_CHAIN_ID => Some(Arc::new(crate::genesis::dev_spec())),
            _ => None,
        }
    }

    /// The first block the node executes on top of.
    pub fn first_state(&self) -> SealedHeader<Header> {
        self.nitro_genesis.clone().unwrap_or_else(|| self.inner.genesis_header.clone())
    }
}

impl EthChainSpec for ArbChainSpec {
    type Header = Header;

    fn chain(&self) -> Chain {
        self.inner.chain()
    }

    fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams {
        self.inner.base_fee_params_at_timestamp(timestamp)
    }

    fn blob_params_at_timestamp(&self, _timestamp: u64) -> Option<BlobParams> {
        None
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
        None
    }

    fn final_paris_total_difficulty(&self) -> Option<U256> {
        None
    }
}

impl Hardforks for ArbChainSpec {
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

impl EthereumHardforks for ArbChainSpec {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.inner.ethereum_fork_activation(fork)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nitro_genesis_is_arbitrum_ones() {
        let spec = ArbChainSpec::mainnet();
        let nitro = spec.nitro_genesis.as_ref().unwrap();
        assert_eq!(nitro.number, NITRO_GENESIS_BLOCK);
        assert_eq!(
            nitro.hash(),
            alloy_primitives::b256!("0x7d237dd685b96381544e223f8906e35645d63b89c19983f2246db48568c07986")
        );
        assert_eq!(crate::executor::arbos_version_of(nitro), 6);
        assert!(spec.is_london_active_at_block(0));
        assert!(!spec.is_shanghai_active_at_timestamp(u64::MAX));
    }
}
