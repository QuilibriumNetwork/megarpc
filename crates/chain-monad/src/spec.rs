//! Monad's chain spec for reth: Ethereum's forks through Shanghai at genesis and Cancun from it,
//! Prague from FOUR and Osaka from NINE (by time), and monad's genesis header (its parent beacon
//! root the empty trie's, unlike reth's default).

use std::fmt::Display;
use std::sync::Arc;

use alloy_consensus::Header;
use alloy_eips::eip1559::BaseFeeParams;
use alloy_eips::eip7840::BlobParams;
use alloy_genesis::Genesis;
use alloy_primitives::{B256, U256, keccak256};
use alloy_rlp::Encodable;
use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, Nibbles};
use reth_chainspec::{
    BaseFeeParamsKind, Chain, ChainHardforks, ChainSpec, DepositContract, EthChainSpec, EthereumHardfork,
    EthereumHardforks, ForkCondition, ForkFilter, ForkId, Hardfork, Hardforks, Head,
};
use reth_network_peers::NodeRecord;
use reth_primitives_traits::SealedHeader;

use crate::chainspec::{MonadChain, Revision};

/// The genesis state root: Ethereum's four-field accounts over the allocation.
#[allow(clippy::needless_update)] // the extension field exists when reth's `account-ext` is on
pub fn genesis_state_root(genesis: &Genesis) -> B256 {
    let mut leaves: Vec<(B256, Vec<u8>)> = genesis
        .alloc
        .iter()
        .map(|(address, account)| {
            let code_hash = account.code.as_ref().map_or(alloy_primitives::KECCAK256_EMPTY, keccak256);
            let leaf = alloy_trie::TrieAccount {
                nonce: account.nonce.unwrap_or_default(),
                balance: account.balance,
                storage_root: EMPTY_ROOT_HASH,
                code_hash,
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
    builder.root()
}

pub fn hardforks(chain: &MonadChain) -> ChainHardforks {
    use EthereumHardfork::*;
    let time = |revision| chain.revision_time(revision).map_or(ForkCondition::Never, ForkCondition::Timestamp);
    ChainHardforks::new(vec![
        (Frontier.boxed(), ForkCondition::Block(0)),
        (Homestead.boxed(), ForkCondition::Block(0)),
        (Dao.boxed(), ForkCondition::Block(0)),
        (Tangerine.boxed(), ForkCondition::Block(0)),
        (SpuriousDragon.boxed(), ForkCondition::Block(0)),
        (Byzantium.boxed(), ForkCondition::Block(0)),
        (Constantinople.boxed(), ForkCondition::Block(0)),
        (Petersburg.boxed(), ForkCondition::Block(0)),
        (Istanbul.boxed(), ForkCondition::Block(0)),
        (MuirGlacier.boxed(), ForkCondition::Block(0)),
        (Berlin.boxed(), ForkCondition::Block(0)),
        (London.boxed(), ForkCondition::Block(0)),
        (ArrowGlacier.boxed(), ForkCondition::Block(0)),
        (GrayGlacier.boxed(), ForkCondition::Block(0)),
        (
            Paris.boxed(),
            ForkCondition::TTD { activation_block_number: 0, fork_block: Some(0), total_difficulty: U256::ZERO },
        ),
        (Shanghai.boxed(), ForkCondition::Timestamp(0)),
        (Cancun.boxed(), ForkCondition::Timestamp(0)),
        (Prague.boxed(), time(Revision::Four)),
        (Osaka.boxed(), time(Revision::Nine)),
    ])
}

/// A Monad chain spec: reth's, with the chain's own rules beside it.
#[derive(Clone, Debug)]
pub struct MonadChainSpec {
    pub inner: ChainSpec<Header>,
    pub monad: Arc<MonadChain>,
}

impl MonadChainSpec {
    pub fn new(chain: Arc<MonadChain>) -> Self {
        let header = chain.genesis_header(genesis_state_root(&chain.genesis));
        let inner = ChainSpec {
            chain: Chain::from_id(chain.chain_id),
            genesis: chain.genesis.clone(),
            genesis_header: SealedHeader::new(header, chain.genesis_hash),
            paris_block_and_final_difficulty: Some((0, U256::ZERO)),
            hardforks: hardforks(&chain),
            deposit_contract: None,
            // reth reads these only to build blocks, which megarpc doesn't.
            base_fee_params: BaseFeeParamsKind::Constant(BaseFeeParams::ethereum()),
            prune_delete_limit: 10_000,
            blob_params: Default::default(),
        };
        Self { inner, monad: chain }
    }

    /// The network with this EVM chain id, if megarpc knows it.
    pub fn for_chain(chain_id: u64) -> Option<Arc<Self>> {
        let chain = crate::chainspec::mainnet();
        (chain.chain_id == chain_id).then(|| Arc::new(Self::new(Arc::new(chain.clone()))))
    }
}

impl EthChainSpec for MonadChainSpec {
    type Header = Header;

    fn chain(&self) -> Chain {
        self.inner.chain()
    }

    fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams {
        self.inner.base_fee_params_at_timestamp(timestamp)
    }

    fn blob_params_at_timestamp(&self, _timestamp: u64) -> Option<BlobParams> {
        // No blob transactions; the blob base fee is its floor.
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
        Some(U256::ZERO)
    }
}

impl Hardforks for MonadChainSpec {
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

impl EthereumHardforks for MonadChainSpec {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.inner.ethereum_fork_activation(fork)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_hashes() {
        let spec = MonadChainSpec::for_chain(143).unwrap();
        assert_eq!(spec.genesis_header().hash_slow(), spec.monad.genesis_hash);
        assert!(spec.is_prague_active_at_timestamp(1_762_266_600));
        assert!(!spec.is_prague_active_at_timestamp(1_762_266_599));
        assert!(spec.is_osaka_active_at_timestamp(1_773_930_600));
    }
}
