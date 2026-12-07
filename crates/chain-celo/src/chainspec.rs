//! Celo's chains: their L2 schedules (celo-kona's registry, `crates/kona/registry/etc/configs.json`)
//! and core contracts (celo-revm's `constants.rs`), from celo-kona `main` (MIT).
//!
//! Celo's L2 runs OP's forks. Mainnet's began at the Cel2 cutover (block 31,056,500) with Regolith
//! to Granite active; Sepolia's started from an L2 genesis. Celo's own forks (`Gingerbread`, Celo's
//! L1 EVM upgrade, and `Cel2`) only set the fork id: no execution rule branches on them.

use alloy_op_hardforks::{ForkCondition, OpChainHardforks, OpHardfork};
use alloy_primitives::{Address, address};

pub const CELO_MAINNET: u64 = 42220;
pub const CELO_SEPOLIA: u64 = 11142220;
pub const CELO_CHAOS: u64 = 11162320;

/// Celo's core contracts on a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CeloAddresses {
    /// CELO's ERC-20 face (token duality): the transfer precompile's only caller.
    pub celo_token: Address,
    /// Where the base fee goes, and the fee currencies' community fund.
    pub fee_handler: Address,
    /// The FeeCurrencyDirectory: the fee currencies, their oracles and intrinsic gas.
    pub fee_currency_directory: Address,
}

const MAINNET_ADDRESSES: CeloAddresses = CeloAddresses {
    celo_token: address!("0x471ece3750da237f93b8e339c536989b8978a438"),
    fee_handler: address!("0xcd437749e43a154c07f3553504c68fbfd56b8778"),
    fee_currency_directory: address!("0x15F344b9E6c3Cb6F0376A36A64928b13F62C6276"),
};

/// A Celo chain.
#[derive(Clone, Debug)]
pub struct CeloChain {
    pub chain_id: u64,
    pub name: &'static str,
    /// The L2's first block (mainnet's Cel2 cutover).
    pub l2_genesis_block: u64,
    /// Regolith to Granite, Holocene, Isthmus and Jovian's times (`None`: not scheduled).
    pub op: [Option<u64>; 4],
    pub addresses: CeloAddresses,
}

impl CeloChain {
    pub fn mainnet() -> Self {
        Self {
            chain_id: CELO_MAINNET,
            name: "celo",
            l2_genesis_block: 31_056_500,
            op: [Some(0), Some(1_752_073_200), Some(1_752_073_200), Some(1_774_958_788)],
            addresses: MAINNET_ADDRESSES,
        }
    }

    pub fn sepolia() -> Self {
        Self {
            chain_id: CELO_SEPOLIA,
            name: "celo-sepolia",
            l2_genesis_block: 0,
            op: [Some(0), Some(0), Some(0), Some(1_773_749_037)],
            addresses: CeloAddresses {
                fee_currency_directory: address!("0x9212Fb72ae65367A7c887eC4Ad9bE310BAC611BF"),
                ..MAINNET_ADDRESSES
            },
        }
    }

    pub fn chaos() -> Self {
        Self {
            chain_id: CELO_CHAOS,
            name: "celo-chaos",
            l2_genesis_block: 0,
            op: [Some(0), Some(0), Some(0), Some(1_772_627_341)],
            addresses: MAINNET_ADDRESSES,
        }
    }

    pub fn for_chain(chain_id: u64) -> Option<Self> {
        match chain_id {
            CELO_MAINNET => Some(Self::mainnet()),
            CELO_SEPOLIA => Some(Self::sepolia()),
            CELO_CHAOS => Some(Self::chaos()),
            _ => None,
        }
    }

    /// OP's forks as Celo schedules them.
    pub fn op_forks(&self) -> OpChainHardforks {
        let [granite, holocene, isthmus, jovian] = self.op;
        let at = |time: Option<u64>| time.map_or(ForkCondition::Never, ForkCondition::Timestamp);
        let mut forks = vec![(OpHardfork::Bedrock, ForkCondition::Block(self.l2_genesis_block))];
        for fork in [
            OpHardfork::Regolith,
            OpHardfork::Canyon,
            OpHardfork::Ecotone,
            OpHardfork::Fjord,
            OpHardfork::Granite,
        ] {
            forks.push((fork, at(granite)));
        }
        forks.push((OpHardfork::Holocene, at(holocene)));
        forks.push((OpHardfork::Isthmus, at(isthmus)));
        forks.push((OpHardfork::Jovian, at(jovian)));
        OpChainHardforks::new(forks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_op_hardforks::OpHardforks;

    #[test]
    fn mainnet_schedule() {
        let forks = CeloChain::mainnet().op_forks();
        assert!(forks.is_granite_active_at_timestamp(1_742_957_258));
        assert!(!forks.is_holocene_active_at_timestamp(1_752_073_199));
        assert!(forks.is_isthmus_active_at_timestamp(1_752_073_200));
        assert!(forks.is_jovian_active_at_timestamp(1_774_958_788));
        assert!(!forks.is_karst_active_at_timestamp(u64::MAX));
    }
}
