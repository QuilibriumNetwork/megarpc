//! Base's chains: OP's forks to Jovian at Base's times, then Base's own, as base/base v1.5.6's
//! `base-common-chains` (vendored, MIT) schedules them: [`BaseChain`] is read from its
//! `ChainConfig`.
//!
//! The OP machinery megarpc runs Base on (op-revm and alloy-op-evm, ported to evm2) knows OP's
//! forks only. Base's forks from Azul keep Jovian's OP rules and add Osaka's EVM, which in OP's
//! terms is Karst's: [`BaseChain::op_forks`] schedules Karst at Azul. What Base's forks add beyond
//! that (their precompiles, BaseTime) is Base's code ([`crate::evm`], [`crate::base_time`]).

use alloy_op_hardforks::{ForkCondition, OpChainHardforks, OpHardfork};

/// Base's own forks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseFork {
    Azul,
    Beryl,
    Cobalt,
    Denim,
    Everest,
}

/// A Base chain.
#[derive(Clone, Debug)]
pub struct BaseChain {
    pub chain_id: u64,
    pub name: &'static str,
    /// Bedrock's block, and Regolith to Jovian's times.
    pub op: [u64; 9],
    /// Azul, Beryl, Cobalt, Denim and Everest's times (`None`: not scheduled).
    pub base: [Option<u64>; 5],
    /// base-common-chains' rollup config, which answers [`Self::upgrade_at`].
    rollup: std::sync::Arc<base_common_genesis::RollupConfig>,
}

pub const BASE_MAINNET: u64 = 8453;
pub const BASE_SEPOLIA: u64 = 84532;

impl BaseChain {
    pub fn mainnet() -> Self {
        Self::for_chain(BASE_MAINNET).expect("built in")
    }

    pub fn sepolia() -> Self {
        Self::for_chain(BASE_SEPOLIA).expect("built in")
    }

    /// A chain base-common-chains knows (mainnet, Sepolia, and Base's devnets).
    pub fn for_chain(chain_id: u64) -> Option<Self> {
        let c = base_common_chains::ChainConfig::by_chain_id(chain_id)?;
        let name = match chain_id {
            BASE_MAINNET => "base",
            BASE_SEPOLIA => "base-sepolia",
            _ => "base-devnet",
        };
        Some(Self {
            chain_id,
            name,
            op: [
                c.bedrock_block,
                c.regolith_timestamp,
                c.canyon_timestamp,
                c.ecotone_timestamp,
                c.fjord_timestamp,
                c.granite_timestamp,
                c.holocene_timestamp,
                c.isthmus_timestamp,
                c.jovian_timestamp,
            ],
            base: [c.azul_timestamp, c.beryl_timestamp, c.cobalt_timestamp, c.denim_timestamp, c.everest_timestamp],
            rollup: std::sync::Arc::new(c.rollup_config()),
        })
    }

    /// The upgrade base/base runs at `timestamp` (its precompile and storage rules key on this).
    pub fn upgrade_at(&self, timestamp: u64) -> base_common_genesis::BaseUpgrade {
        use base_common_chains::BaseUpgradeExt;
        base_common_genesis::BaseUpgrade::from_timestamp(&*self.rollup, timestamp)
    }

    /// The Beryl activation registry's admin (base/base's `beryl_activation_admin_address`).
    pub fn activation_admin(&self) -> Option<alloy_primitives::Address> {
        base_common_chains::ChainConfig::beryl_activation_admin_address_by_chain_id(self.chain_id)
    }

    pub fn activation(&self, fork: BaseFork) -> Option<u64> {
        self.base[fork as usize]
    }

    pub fn is_active(&self, fork: BaseFork, timestamp: u64) -> bool {
        self.activation(fork).is_some_and(|at| timestamp >= at)
    }

    /// The latest of Base's forks active at `timestamp`.
    pub fn base_fork_at(&self, timestamp: u64) -> Option<BaseFork> {
        [BaseFork::Everest, BaseFork::Denim, BaseFork::Cobalt, BaseFork::Beryl, BaseFork::Azul]
            .into_iter()
            .find(|f| self.is_active(*f, timestamp))
    }

    /// OP's forks as Base schedules them, with Karst (OP's Osaka) at Azul.
    pub fn op_forks(&self) -> OpChainHardforks {
        let [bedrock, regolith, canyon, ecotone, fjord, granite, holocene, isthmus, jovian] = self.op;
        let mut forks = vec![
            (OpHardfork::Bedrock, ForkCondition::Block(bedrock)),
            (OpHardfork::Regolith, ForkCondition::Timestamp(regolith)),
            (OpHardfork::Canyon, ForkCondition::Timestamp(canyon)),
            (OpHardfork::Ecotone, ForkCondition::Timestamp(ecotone)),
            (OpHardfork::Fjord, ForkCondition::Timestamp(fjord)),
            (OpHardfork::Granite, ForkCondition::Timestamp(granite)),
            (OpHardfork::Holocene, ForkCondition::Timestamp(holocene)),
            (OpHardfork::Isthmus, ForkCondition::Timestamp(isthmus)),
            (OpHardfork::Jovian, ForkCondition::Timestamp(jovian)),
        ];
        if let Some(azul) = self.activation(BaseFork::Azul) {
            forks.push((OpHardfork::Karst, ForkCondition::Timestamp(azul)));
        }
        OpChainHardforks::new(forks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_op_hardforks::OpHardforks;

    /// Base mainnet activated OP's forks through Jovian at OP Mainnet's times (alloy-op-hardforks
    /// defined Base's as OP's until it dropped chain schedules), so they match op-reth's OP Mainnet
    /// spec.
    #[test]
    fn mainnet_schedules_match_op_mainnets_to_jovian() {
        let ours = BaseChain::mainnet().op_forks();
        let theirs = &*reth_optimism_chainspec::OP_MAINNET;
        for ts in [1_686_789_347, 1_704_992_401, 1_720_627_201, 1_746_806_401, 1_764_691_201, 1_779_991_199] {
            assert_eq!(ours.is_jovian_active_at_timestamp(ts), theirs.is_jovian_active_at_timestamp(ts), "{ts}");
            assert_eq!(ours.is_isthmus_active_at_timestamp(ts), theirs.is_isthmus_active_at_timestamp(ts), "{ts}");
            assert_eq!(ours.is_canyon_active_at_timestamp(ts), theirs.is_canyon_active_at_timestamp(ts), "{ts}");
        }
        assert!(ours.is_karst_active_at_timestamp(1_779_991_200));
        assert!(!ours.is_karst_active_at_timestamp(1_779_991_199));
    }

    /// The times this module had hardcoded from base/base's config.rs before reading it.
    #[test]
    fn mainnet_and_sepolia_times() {
        let m = BaseChain::mainnet();
        assert_eq!(m.op[8], 1_764_691_201);
        assert_eq!(m.base, [Some(1_779_991_200), Some(1_782_410_400), Some(1_790_791_200), Some(1_793_901_600), None]);
        let s = BaseChain::sepolia();
        assert_eq!(s.op[8], 1_763_568_001);
        assert_eq!(s.base, [Some(1_776_708_000), Some(1_781_805_600), Some(1_790_186_400), Some(1_792_605_600), None]);
    }

    #[test]
    fn upgrades_by_time() {
        use base_common_genesis::BaseUpgrade;
        let chain = BaseChain::mainnet();
        assert_eq!(chain.upgrade_at(1_779_991_199), BaseUpgrade::Jovian);
        assert_eq!(chain.upgrade_at(1_782_410_400), BaseUpgrade::Beryl);
        assert_eq!(chain.upgrade_at(1_790_791_200), BaseUpgrade::Cobalt);
        assert_eq!(chain.upgrade_at(1_800_000_000), BaseUpgrade::Denim);
        assert!(chain.activation_admin().is_some());
    }

    #[test]
    fn base_forks_by_time() {
        let chain = BaseChain::mainnet();
        assert_eq!(chain.base_fork_at(1_779_991_199), None);
        assert_eq!(chain.base_fork_at(1_782_410_400), Some(BaseFork::Beryl));
        assert_eq!(chain.base_fork_at(1_800_000_000), Some(BaseFork::Denim));
    }
}
