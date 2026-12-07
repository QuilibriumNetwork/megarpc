//! The node's own JSON-RPC serves Gnosis headers as Ethereum's; a pre-merge
//! block's AuRa seal isn't shown.

use reth_primitives_traits::SealedHeader;
use reth_rpc_traits::FromConsensusHeader;

use crate::GnosisHeader;

impl FromConsensusHeader<GnosisHeader> for alloy_rpc_types_eth::Header<alloy_consensus::Header> {
    fn from_consensus_header(header: SealedHeader<GnosisHeader>, block_size: Option<usize>) -> Self {
        let (header, hash) = header.split();
        Self::from_consensus(
            alloy_primitives::Sealed::new_unchecked(header.inner, hash),
            None,
            block_size.map(alloy_primitives::U256::from),
        )
    }
}
