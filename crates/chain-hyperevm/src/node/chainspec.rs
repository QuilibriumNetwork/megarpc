//! The node's chain spec: [`chain_spec`]'s, with a genesis header whose hash is the one block 1
//! names. Block 0's contents were never published, so its header here only carries that hash;
//! nothing reads its fields.

use std::sync::Arc;

use alloy_consensus::{EMPTY_OMMER_ROOT_HASH, Header};
use alloy_primitives::B256;
use alloy_trie::EMPTY_ROOT_HASH;
use reth_chainspec::ChainSpec;
use reth_primitives_traits::SealedHeader;

use crate::spec::{MAINNET, MAINNET_GENESIS_HASH, Network, chain_spec};

/// The spec of `network`'s node: mainnet only. Testnet starts from an hl-node state snapshot, which
/// the node doesn't import.
pub fn node_spec(network: &Network) -> eyre::Result<Arc<ChainSpec>> {
    if network.chain_id != MAINNET {
        eyre::bail!(
            "HyperEVM testnet can't be replayed from its genesis (its archive starts at block 18,000,000) and \
             the node doesn't import hl-node state snapshots"
        );
    }
    let mut spec = (*chain_spec(MAINNET)).clone();
    let header = Header {
        ommers_hash: EMPTY_OMMER_ROOT_HASH,
        transactions_root: EMPTY_ROOT_HASH,
        receipts_root: EMPTY_ROOT_HASH,
        withdrawals_root: Some(EMPTY_ROOT_HASH),
        base_fee_per_gas: Some(crate::node::consensus::MIN_BASE_FEE),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::ZERO),
        ..Default::default()
    };
    spec.genesis_header = SealedHeader::new(header, MAINNET_GENESIS_HASH);
    Ok(Arc::new(spec))
}

#[cfg(test)]
mod tests {
    use reth_chainspec::EthChainSpec;

    use super::*;

    #[test]
    fn mainnet_genesis_is_the_hash_block_one_names() {
        let spec = node_spec(&Network::MAINNET).unwrap();
        assert_eq!(spec.genesis_hash(), MAINNET_GENESIS_HASH);
        assert_eq!(spec.chain().id(), 999);
        assert_eq!(spec.genesis().alloc.len(), 2);
        assert!(node_spec(&Network::TESTNET).is_err());
    }
}
