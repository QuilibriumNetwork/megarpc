//! The C-Chain as reth's chain spec: Ethereum's forks (Berlin and London by block, Shanghai and
//! Cancun by time) over the C-Chain's genesis, with [`AvalancheChain`]'s parameters alongside.
//! The C-Chain has no devp2p network: blocks come from Avalanche's ([`crate::driver`]).

use std::fmt::Display;
use std::sync::Arc;

use alloy_consensus::{EMPTY_OMMER_ROOT_HASH, Header};
use alloy_eips::eip1559::BaseFeeParams;
use alloy_eips::eip7840::BlobParams;
use alloy_genesis::Genesis;
use alloy_primitives::{B256, Bytes, U256, keccak256};
use alloy_rlp::{Encodable, Header as RlpHeader};
use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, Nibbles};
use reth_chainspec::{
    BaseFeeParamsKind, Chain, ChainHardforks, ChainSpec, DepositContract, EthChainSpec, EthereumHardfork,
    EthereumHardforks, ForkCondition, ForkFilter, ForkId, Hardfork, Hardforks, Head,
};
use reth_network_peers::NodeRecord;
use reth_primitives_traits::SealedHeader;

use crate::chainspec::{AvalancheChain, Fork};
use crate::header::{AvalancheHeader, HeaderExt};

/// A C-Chain account leaf: Ethereum's fields, then the held-asset flag (an empty string when
/// false), as coreth's state accounts encode.
pub fn account_leaf(nonce: u64, balance: U256, storage_root: B256, code_hash: B256, held: bool) -> Vec<u8> {
    let flag: &[u8] = if held { &[0x01] } else { &[alloy_rlp::EMPTY_STRING_CODE] };
    let payload = nonce.length() + balance.length() + storage_root.length() + code_hash.length() + flag.len();
    let mut out = Vec::new();
    RlpHeader { list: true, payload_length: payload }.encode(&mut out);
    nonce.encode(&mut out);
    balance.encode(&mut out);
    storage_root.encode(&mut out);
    code_hash.encode(&mut out);
    out.extend_from_slice(flag);
    out
}

/// The storage root of a genesis account's storage.
fn storage_root(storage: &std::collections::BTreeMap<B256, B256>) -> B256 {
    let mut leaves: Vec<(B256, Vec<u8>)> = storage
        .iter()
        .filter(|(_, v)| !v.is_zero())
        .map(|(k, v)| (keccak256(k), alloy_rlp::encode(U256::from_be_bytes(v.0))))
        .collect();
    leaves.sort();
    let mut builder = HashBuilder::default();
    for (key, value) in &leaves {
        builder.add_leaf(Nibbles::unpack(key), value);
    }
    builder.root()
}

/// The genesis state root, with C-Chain account leaves.
pub fn genesis_state_root(genesis: &Genesis) -> B256 {
    let mut leaves: Vec<(B256, Vec<u8>)> = genesis
        .alloc
        .iter()
        .map(|(address, account)| {
            let code_hash = account.code.as_ref().map_or(alloy_primitives::KECCAK256_EMPTY, keccak256);
            let root = account.storage.as_ref().map_or(EMPTY_ROOT_HASH, storage_root);
            let nonce = account.nonce.unwrap_or_default();
            (keccak256(address), account_leaf(nonce, account.balance, root, code_hash, false))
        })
        .collect();
    leaves.sort();
    let mut builder = HashBuilder::default();
    for (key, value) in &leaves {
        builder.add_leaf(Nibbles::unpack(key), value);
    }
    builder.root()
}

/// The genesis header (`cchain/genesis.go`'s `block()`): no base fee (Apricot Phase 3 came later)
/// and a zero ext data hash.
pub fn genesis_header(chain: &AvalancheChain) -> AvalancheHeader {
    let g = &chain.genesis;
    AvalancheHeader {
        inner: Header {
            parent_hash: B256::ZERO,
            ommers_hash: EMPTY_OMMER_ROOT_HASH,
            beneficiary: g.coinbase,
            state_root: genesis_state_root(g),
            transactions_root: EMPTY_ROOT_HASH,
            receipts_root: EMPTY_ROOT_HASH,
            logs_bloom: Default::default(),
            difficulty: g.difficulty,
            number: 0,
            gas_limit: g.gas_limit,
            gas_used: 0,
            timestamp: g.timestamp,
            extra_data: Bytes::from(g.extra_data.to_vec()),
            mix_hash: g.mix_hash,
            nonce: g.nonce.into(),
            ..Default::default()
        },
        ext: HeaderExt::default(),
        ext_data: Bytes::new(),
        own_state_root: None,
    }
}

/// Ethereum's forks on the C-Chain.
pub fn hardforks(chain: &AvalancheChain) -> ChainHardforks {
    use EthereumHardfork::*;
    let time = |fork| chain.fork_time(fork).map_or(ForkCondition::Never, ForkCondition::Timestamp);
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
        (Berlin.boxed(), ForkCondition::Block(chain.berlin_block)),
        (London.boxed(), ForkCondition::Block(chain.london_block)),
        (Shanghai.boxed(), time(Fork::Durango)),
        (Cancun.boxed(), time(Fork::Etna)),
    ])
}

/// A C-Chain network's spec.
#[derive(Clone, Debug)]
pub struct AvalancheChainSpec {
    pub inner: ChainSpec<AvalancheHeader>,
    pub avalanche: Arc<AvalancheChain>,
}

impl AvalancheChainSpec {
    pub fn new(chain: AvalancheChain) -> Self {
        let header = genesis_header(&chain);
        let hash = chain.genesis_hash;
        let inner = ChainSpec {
            chain: Chain::from_id(chain.chain_id),
            genesis: chain.genesis.clone(),
            genesis_header: SealedHeader::new(header, hash),
            paris_block_and_final_difficulty: None,
            hardforks: hardforks(&chain),
            deposit_contract: None,
            // reth reads these only to build blocks, which megarpc doesn't.
            base_fee_params: BaseFeeParamsKind::Constant(BaseFeeParams::ethereum()),
            prune_delete_limit: 10_000,
            blob_params: Default::default(),
        };
        Self { inner, avalanche: Arc::new(chain) }
    }

    /// The network with this EVM chain id, if megarpc knows it.
    pub fn for_chain(chain_id: u64) -> eyre::Result<Option<Arc<Self>>> {
        Ok(crate::chainspec::by_chain_id(chain_id)?.map(|c| Arc::new(Self::new(c))))
    }
}

impl EthChainSpec for AvalancheChainSpec {
    type Header = AvalancheHeader;

    fn chain(&self) -> Chain {
        self.inner.chain()
    }

    fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams {
        self.inner.base_fee_params_at_timestamp(timestamp)
    }

    fn blob_params_at_timestamp(&self, _timestamp: u64) -> Option<BlobParams> {
        // No blob transactions; Cancun's blob gas price is its floor.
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

    fn genesis_header(&self) -> &AvalancheHeader {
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

impl Hardforks for AvalancheChainSpec {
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

impl EthereumHardforks for AvalancheChainSpec {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.inner.ethereum_fork_activation(fork)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The genesis header, its state root from C-Chain account leaves, hashes to the chain's.
    #[test]
    fn genesis_hashes() {
        for chain in [crate::chainspec::mainnet().unwrap(), crate::chainspec::fuji().unwrap()] {
            let header = genesis_header(&chain);
            assert_eq!(
                header.inner.state_root,
                alloy_primitives::b256!("0xd65eb1b8604a7aa497d41cd6372663785a5f809a17bd192edb86658ef24e29cc")
            );
            assert_eq!(header.hash_slow(), chain.genesis_hash, "{}", chain.name);
        }
    }
}
