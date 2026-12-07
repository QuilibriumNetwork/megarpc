//! Polygon's chains as reth's chain spec: Ethereum's forks by block over Polygon's genesis, with
//! Bor's parameters ([`PolygonChain`]) alongside, and Bor's bootnodes.
//!
//! Bor's fork id (`core/forkid`) counts Ethereum's forks only: every Bor fork predates Bor counting
//! them (its `preForkIDBorForks`), so peers agree on reth's fork id from the Ethereum forks.

use std::fmt::Display;
use std::sync::Arc;

use alloy_consensus::Header;
use alloy_eips::eip1559::BaseFeeParams;
use alloy_eips::eip7840::BlobParams;
use alloy_genesis::Genesis;
use alloy_primitives::{B256, U256};
use reth_chainspec::{
    BaseFeeParamsKind, Chain, ChainSpec, DepositContract, EthChainSpec, EthereumHardfork, EthereumHardforks,
    ForkCondition, ForkFilter, ForkId, Hardfork, Hardforks, Head,
};
use reth_network_peers::NodeRecord;
use reth_primitives_traits::SealedHeader;

use crate::chainspec::{self, PolygonChain};

/// Mainnet's bootnodes: Polygon's published seeds (docs.polygon.technology, "Seed and
/// bootnodes"), then Bor's built-in ones (`params.BorMainnetBootnodes`).
pub const MAINNET_BOOTNODES: &[&str] = &[
    "enode://48e6326841ce106f6b4e229a1be7e98a1d12be57e328b08cb461f6744ae4e78f5ec2340996ce9b40928a1a90137aadea13e25ca34774b52a3600d13a52c5c7bb@34.185.209.56:30303",
    "enode://8ab6905fe76aa9001adb77135250e918db888cac216870c0e95cf26650d83d31d8c2c93d54c3333e0a2196517c41651d174b743ec3e11f44e595f62b77fec7ba@34.185.162.14:30303",
    "enode://02e0b33cf60fb1f88f853c7c04830156151f4acd1c36173cd3fe1f375801fb4f5be5b3a89c98527915d37ed217752933c3faf4c820df740c9dd681294caebcf6@34.179.171.228:30303",
    "enode://079c387b65b09674825462ea63c528ca996af7b03d19b1b2ab6557347434838067db6dd7ae5e0c2e08d5ba164117f3d7faffbf3e890cb91cffbdf45a433ddfce@35.246.166.189:30303",
    "enode://191d06720948ae0119343e5798098f5b1f95a308174c4119d226da91833bc0176009bcc8bf5012e490500562d4d5b5427c307b01f3485b2e8351ac5afd946864@34.142.28.190:30303",
    "enode://30a4651b245e9a0cec674b9ecb5a06ca01553aa727e14a77d0f1ccdb9e48a975f3be631505f417aae438be545ac3b290cd3ed00bef96efd7fb0fb7f916397b3f@34.39.56.114:30303",
    "enode://b950b98b92e118551d79c7280b97ddfcdf3dacb620367ebd45e8382f8e69390df192055386221025ffd3c03912da2aadf668ae6ea7b35f391d82ef87452b3f02@34.147.169.102:30303",
    "enode://5f6232dc546bf615c7b5bc1c896323340892a1c41097a89a1d38385a5d48bb02f9023377e526911a9da6e4112415aa9f3803cbeeef8243a2bfc4a3d0219ae69e@35.230.142.203:30303",
    "enode://e4fb013061eba9a2c6fb0a41bbd4149f4808f0fb7e88ec55d7163f19a6f02d64d0ce5ecc81528b769ba552a7068057432d44ab5e9e42842aff5b4709aa2c3f3b@34.89.75.187:30303",
    "enode://a49da6300403cf9b31e30502eb22c142ba4f77c9dda44990bccce9f2121c3152487ee95ee55c6b92d4cdce77845e40f59fd927da70ea91cf935b23e262236d75@34.142.43.249:30303",
];

/// Amoy's: Polygon's published seeds, then Bor's (`params.AmoyBootnodes`).
pub const AMOY_BOOTNODES: &[&str] = &[
    "enode://8b62d23881dddc0ea26e88f3b15b4d3a04a6dc4480bec4b2121aff02126d4a0fb50032880772a0a7cfe408938a3863c6635d6f674298255c54a4cbef1ad0992c@34.89.255.109:30303",
    "enode://9fa548b9d1c6760df0f80214d354dffd008a1d56509e4bd12342c84322b5c974b71d38275401a8ca0f2b24437e8609975be1de906090234e84e986739e0f82b3@34.89.119.250:30303",
    "enode://26f30c60179b60d976f0ff2f7e197147479a9609fa38af13a7168f0bfeb842adad8750bc3f8e8d46ceacf2071981c492c2bb6760537ca0eb870e9aece7a59b31@34.89.40.235:30303",
    "enode://c4245ae8a1b7c4452b24c9d0384ed47c6bb657f3d23d0cc62bccee54d71d1b5fc76225693474070feaa834780a5b274126aef56c2f4f4537cbe81478e45ac242@34.179.189.75:30303",
    "enode://c9c8c18cde48b41d46ced0c564496aef721a9b58f8724025a0b1f3f26f1b826f31786f890f8f8781e18b16dbb3c7bff805c7304d1273ac11630ed25a3f0dc41c@34.89.39.114:30303",
    "enode://0ef8758cafc0063405f3f31fe22f2a3b566aa871bd7cd405e35954ec8aa7237c21e1ccc1f65f1b6099ab36db029362bc2fecf001a771b3d9803bbf1968508cef@35.197.249.21:30303",
];

/// Mainnet's DNS discovery tree (Polygon's published node list).
pub const MAINNET_DNS: &str = "enrtree://AKUEZKN7PSKVNR65FZDHECMKOJQSGPARGTPPBI7WS2VUL4EGR6XPC@pos.polygon-peers.io";
/// Amoy's.
pub const AMOY_DNS: &str = "enrtree://AKUEZKN7PSKVNR65FZDHECMKOJQSGPARGTPPBI7WS2VUL4EGR6XPC@amoy.polygon-peers.io";

/// A Polygon chain's spec.
#[derive(Clone, Debug)]
pub struct PolygonChainSpec {
    pub inner: ChainSpec,
    pub bor: Arc<PolygonChain>,
    pub bootnodes: Vec<NodeRecord>,
    /// The chain's DNS discovery tree (EIP-1459).
    pub dns: Option<&'static str>,
}

impl PolygonChainSpec {
    pub fn new(bor: PolygonChain, bootnodes: &[&str], dns: Option<&'static str>) -> Self {
        let header = bor.genesis_header();
        let hash = bor.genesis_hash;
        let inner = ChainSpec {
            chain: Chain::from_id(bor.chain_id),
            genesis: bor.genesis.clone(),
            genesis_header: SealedHeader::new(header, hash),
            paris_block_and_final_difficulty: None,
            hardforks: bor.hardforks(),
            deposit_contract: None,
            // Bor's base fee rules change by block (`crate::consensus`); reth reads these only to
            // build blocks, which megarpc doesn't.
            base_fee_params: BaseFeeParamsKind::Constant(BaseFeeParams::new(64, 2)),
            prune_delete_limit: 10_000,
            blob_params: Default::default(),
        };
        let bootnodes = bootnodes.iter().filter_map(|b| b.parse().ok()).collect();
        Self { inner, bor: Arc::new(bor), bootnodes, dns }
    }

    pub fn mainnet() -> eyre::Result<Self> {
        Ok(Self::new(chainspec::mainnet()?, MAINNET_BOOTNODES, Some(MAINNET_DNS)))
    }

    pub fn amoy() -> eyre::Result<Self> {
        Ok(Self::new(chainspec::amoy()?, AMOY_BOOTNODES, Some(AMOY_DNS)))
    }

    /// The chain with this id, if megarpc knows it.
    pub fn for_chain(chain_id: u64) -> eyre::Result<Option<Arc<Self>>> {
        Ok(match chain_id {
            137 => Some(Arc::new(Self::mainnet()?)),
            80_002 => Some(Arc::new(Self::amoy()?)),
            _ => None,
        })
    }
}

impl EthChainSpec for PolygonChainSpec {
    type Header = Header;

    fn chain(&self) -> Chain {
        self.inner.chain()
    }

    fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams {
        self.inner.base_fee_params_at_timestamp(timestamp)
    }

    fn blob_params_at_timestamp(&self, _timestamp: u64) -> Option<BlobParams> {
        // Polygon has no blobs.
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
        (!self.bootnodes.is_empty()).then(|| self.bootnodes.clone())
    }

    fn final_paris_total_difficulty(&self) -> Option<U256> {
        None
    }
}

impl Hardforks for PolygonChainSpec {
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

impl EthereumHardforks for PolygonChainSpec {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.inner.ethereum_fork_activation(fork)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bor's fork id: CRC-32 over the genesis hash and each Ethereum fork block (Bor's own forks
    /// left out), as `core/forkid` computes it.
    #[test]
    fn fork_ids_are_bors() {
        let spec = PolygonChainSpec::mainnet().unwrap();
        let mut crc = crc32(spec.genesis_hash().as_slice(), 0);
        let mut expected = Vec::new();
        for fork in [3_395_000u64, 14_750_000, 23_850_000, 50_523_000, 54_876_000, 73_440_256] {
            expected.push((fork - 1, crc, fork));
            crc = crc32(&fork.to_be_bytes(), crc);
        }
        for (head, hash, next) in expected {
            let id = spec.fork_id(&Head { number: head, ..Default::default() });
            assert_eq!((id.hash.0, id.next), (hash.to_be_bytes(), next), "at block {head}");
        }
        let latest = spec.fork_id(&Head { number: 98_000_000, timestamp: 1_800_000_000, ..Default::default() });
        assert_eq!((latest.hash.0, latest.next), (crc.to_be_bytes(), 0));
        assert_eq!(spec.bootnodes().unwrap().len(), 10);
    }

    /// CRC-32 (IEEE), continuing from `crc` (Go's `crc32.Update`).
    fn crc32(data: &[u8], crc: u32) -> u32 {
        let mut crc = !crc;
        for byte in data {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            }
        }
        !crc
    }
}
