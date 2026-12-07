//! The node's own JSON-RPC serves C-Chain headers as Ethereum's (their C-Chain fields aren't
//! shown; megarpc's own API serves balances, not headers).

use reth_primitives_traits::SealedHeader;
use reth_rpc_traits::FromConsensusHeader;

use crate::header::AvalancheHeader;

impl FromConsensusHeader<AvalancheHeader> for alloy_rpc_types_eth::Header<alloy_consensus::Header> {
    fn from_consensus_header(header: SealedHeader<AvalancheHeader>, block_size: Option<usize>) -> Self {
        let (header, hash) = header.split();
        Self::from_consensus(
            alloy_primitives::Sealed::new_unchecked(header.inner, hash),
            None,
            block_size.map(alloy_primitives::U256::from),
        )
    }
}
