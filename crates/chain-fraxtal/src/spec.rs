//! Fraxtal mainnet's schedule: the superchain registry's to Granite, then Fraxtal's own forks.
//! Fraxtal left the superchain's upgrade cadence after Granite, and the registry stops there; its
//! later forks are in its node configuration (FraxFinance/fraxtal-node `mainnet/rollup.json`, MIT):
//! Holocene and Isthmus (with Ethereum's Prague, as OP's specs map it), and no Jovian yet.

use std::sync::Arc;

use alloy_hardforks::{EthereumHardfork, ForkCondition};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_forks::OpHardfork;

use crate::migrations::{FRAXTAL_MAINNET, MigrationTimes};

/// Fraxtal mainnet's Holocene (2025-04-07 19:00:01 UTC).
pub const HOLOCENE_TIME: u64 = 1_744_052_401;
/// Fraxtal mainnet's Isthmus (2025-08-20 19:00:01 UTC).
pub const ISTHMUS_TIME: u64 = 1_755_716_401;

/// Fraxtal mainnet's node spec.
pub fn chain_spec() -> Option<Arc<OpChainSpec>> {
    let mut spec = (*megarpc_chain_op::chain_spec(FRAXTAL_MAINNET)?).clone();
    let forks = &mut spec.inner.hardforks;
    forks.insert(OpHardfork::Holocene, ForkCondition::Timestamp(HOLOCENE_TIME));
    forks.insert(OpHardfork::Isthmus, ForkCondition::Timestamp(ISTHMUS_TIME));
    forks.insert(EthereumHardfork::Prague, ForkCondition::Timestamp(ISTHMUS_TIME));
    Some(Arc::new(spec))
}

/// The rollup config kona derives Fraxtal mainnet with: the registry's, with Fraxtal's forks.
pub fn rollup_config() -> Option<kona_genesis::RollupConfig> {
    let mut rollup = megarpc_chain_op::rollup_config(FRAXTAL_MAINNET)?;
    rollup.hardforks.holocene_time = Some(HOLOCENE_TIME);
    rollup.hardforks.pectra_blob_schedule_time = None;
    rollup.hardforks.isthmus_time = Some(ISTHMUS_TIME);
    Some(rollup)
}

/// The forks whose activation blocks migrate state, from `spec`.
pub fn migration_times(spec: &OpChainSpec) -> MigrationTimes {
    let at = |fork: OpHardfork| match spec.inner.hardforks.fork(fork) {
        ForkCondition::Timestamp(time) => Some(time),
        _ => None,
    };
    MigrationTimes { granite: at(OpHardfork::Granite), holocene: at(OpHardfork::Holocene), isthmus: at(OpHardfork::Isthmus) }
}

#[cfg(test)]
mod tests {
    use reth_chainspec::{EthChainSpec, EthereumHardforks};
    use reth_optimism_forks::OpHardforks;

    use super::*;

    #[test]
    fn fraxtals_forks() {
        let spec = chain_spec().unwrap();
        assert_eq!(spec.chain().id(), FRAXTAL_MAINNET);
        assert!(spec.is_holocene_active_at_timestamp(HOLOCENE_TIME));
        assert!(!spec.is_holocene_active_at_timestamp(HOLOCENE_TIME - 1));
        assert!(spec.is_isthmus_active_at_timestamp(ISTHMUS_TIME));
        assert!(spec.is_prague_active_at_timestamp(ISTHMUS_TIME));
        assert!(!spec.is_prague_active_at_timestamp(ISTHMUS_TIME - 1));
        assert!(!spec.is_jovian_active_at_timestamp(u64::MAX));
        assert_eq!(
            migration_times(&spec),
            MigrationTimes { granite: Some(1_738_958_401), holocene: Some(HOLOCENE_TIME), isthmus: Some(ISTHMUS_TIME) }
        );
        // (the registry's genesis)
        assert_eq!(
            spec.genesis_hash(),
            alloy_primitives::b256!("0x521982bd54239dc71269eefb58601762cc15cfb2978e0becb46af7962ed6bfaa")
        );
        let rollup = rollup_config().unwrap();
        assert_eq!(rollup.hardforks.isthmus_time, Some(ISTHMUS_TIME));
        assert_eq!(rollup.hardforks.jovian_time, None);
    }
}
