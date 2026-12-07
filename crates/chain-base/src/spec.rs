//! Base's reth chain spec: base/base v1.5.6's `BaseChainSpec` construction
//! (`crates/execution/chainspec`, MIT) as op-reth's [`OpChainSpec`], so the embedded op-reth node
//! (megarpc's port on reth v2.11) runs Base.
//!
//! The fork list is Base's: Ethereum's forks at genesis, then each Base upgrade with the Ethereum
//! fork it brings (Shanghai at Canyon, Cancun at Ecotone, Prague at Isthmus, Osaka at Azul). op-reth
//! reads OP's forks by name, and Base's upgrades to Jovian carry OP's names. One entry is megarpc's:
//! OP's Karst at Azul, the rules op-revm runs Base's Azul and later with ([`crate::chainspec`]).
//! It shares Azul's time, so the fork id (EIP-2124) is Base's.

use std::sync::Arc;

use alloy_genesis::Genesis;
use alloy_op_hardforks::OpHardfork;
use alloy_primitives::{B256, U256};
use base_common_chains::{BaseUpgradeExt, ChainConfig, ChainUpgrades};
use base_common_genesis::BaseUpgrade;
use reth_chainspec::{BaseFeeParams, BaseFeeParamsKind, ChainHardforks, ChainSpec, EthereumHardfork, ForkCondition, Hardfork};
use reth_network_peers::NodeRecord;
use reth_optimism_chainspec::{OpChainSpec, make_op_genesis_header};
use reth_primitives_traits::SealedHeader;

/// Base's execution fork list (base/base's `ChainUpgradesExt::to_chain_upgrades`), with Karst at
/// Azul.
pub fn upgrades(config: &ChainConfig) -> ChainHardforks {
    let schedule = ChainUpgrades::new(BaseUpgrade::forks_for(config));
    let at = |fork: BaseUpgrade| schedule[fork];
    let mut forks: Vec<(Box<dyn Hardfork>, ForkCondition)> = vec![
        (EthereumHardfork::Frontier.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::Homestead.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::Tangerine.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::SpuriousDragon.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::Byzantium.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::Constantinople.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::Petersburg.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::Istanbul.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::MuirGlacier.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::Berlin.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::London.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::ArrowGlacier.boxed(), ForkCondition::Block(0)),
        (EthereumHardfork::GrayGlacier.boxed(), ForkCondition::Block(0)),
        (
            EthereumHardfork::Paris.boxed(),
            ForkCondition::TTD { activation_block_number: 0, fork_block: Some(0), total_difficulty: U256::ZERO },
        ),
    ];
    forks.push((BaseUpgrade::Bedrock.boxed(), at(BaseUpgrade::Bedrock)));
    forks.push((BaseUpgrade::Regolith.boxed(), at(BaseUpgrade::Regolith)));
    let canyon = at(BaseUpgrade::Canyon);
    forks.push((EthereumHardfork::Shanghai.boxed(), canyon));
    forks.push((BaseUpgrade::Canyon.boxed(), canyon));
    let ecotone = at(BaseUpgrade::Ecotone);
    forks.push((EthereumHardfork::Cancun.boxed(), ecotone));
    forks.push((BaseUpgrade::Ecotone.boxed(), ecotone));
    forks.push((BaseUpgrade::Fjord.boxed(), at(BaseUpgrade::Fjord)));
    forks.push((BaseUpgrade::Granite.boxed(), at(BaseUpgrade::Granite)));
    forks.push((BaseUpgrade::Holocene.boxed(), at(BaseUpgrade::Holocene)));
    let scheduled = |c: &ForkCondition| !matches!(c, ForkCondition::Never);
    let isthmus = at(BaseUpgrade::Isthmus);
    if scheduled(&isthmus) {
        forks.push((EthereumHardfork::Prague.boxed(), isthmus));
        forks.push((BaseUpgrade::Isthmus.boxed(), isthmus));
    }
    let jovian = at(BaseUpgrade::Jovian);
    if scheduled(&jovian) {
        forks.push((BaseUpgrade::Jovian.boxed(), jovian));
    }
    let azul = at(BaseUpgrade::Azul);
    if scheduled(&azul) {
        forks.push((EthereumHardfork::Osaka.boxed(), azul));
        forks.push((BaseUpgrade::Azul.boxed(), azul));
        // megarpc: op-revm's name for Base's Azul EVM
        forks.push((OpHardfork::Karst.boxed(), azul));
    }
    for fork in [BaseUpgrade::Beryl, BaseUpgrade::Cobalt, BaseUpgrade::Denim, BaseUpgrade::Everest] {
        let condition = at(fork);
        if scheduled(&condition) {
            forks.push((Box::new(fork) as Box<dyn Hardfork>, condition));
        }
    }
    ChainHardforks::new(forks)
}

/// Base's chain spec for a chain base-common-chains knows.
pub fn chain_spec(chain_id: u64) -> Option<Arc<OpChainSpec>> {
    let config = ChainConfig::by_chain_id(chain_id)?;
    let genesis: Genesis = serde_json::from_str(config.genesis_json).expect("base/base's genesis parses");
    let hardforks = upgrades(config);
    let header = make_op_genesis_header(&genesis, &hardforks);
    let genesis_header = match config.genesis_l2_hash {
        B256::ZERO => SealedHeader::seal_slow(header),
        hash => SealedHeader::new(header, hash),
    };
    let fees = config.fee_config();
    let base_fee_params = BaseFeeParamsKind::Variable(
        vec![
            (
                EthereumHardfork::London.boxed(),
                BaseFeeParams::new(fees.eip1559_denominator as u128, fees.eip1559_elasticity as u128),
            ),
            (
                BaseUpgrade::Canyon.boxed(),
                BaseFeeParams::new(fees.eip1559_denominator_canyon as u128, fees.eip1559_elasticity as u128),
            ),
        ]
        .into(),
    );
    Some(Arc::new(OpChainSpec::new(ChainSpec {
        chain: chain_id.into(),
        genesis_header,
        genesis,
        paris_block_and_final_difficulty: Some((0, U256::ZERO)),
        hardforks,
        base_fee_params,
        prune_delete_limit: config.prune_delete_limit,
        ..Default::default()
    })))
}

/// Base's execution-layer bootnodes (base/base's `ChainConfig::bootnodes.execution`; op-reth's
/// spec would answer OP's).
pub fn bootnodes(chain_id: u64) -> Vec<NodeRecord> {
    ChainConfig::by_chain_id(chain_id)
        .map(|config| config.bootnodes.execution.iter().filter_map(|node| node.parse().ok()).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_op_hardforks::OpHardforks;
    use reth_chainspec::{EthChainSpec, EthereumHardforks, ForkHash, ForkId, Head};

    #[test]
    fn mainnet_genesis_and_forks() {
        let spec = chain_spec(8453).unwrap();
        assert_eq!(
            spec.genesis_hash(),
            alloy_primitives::b256!("f712aa9241cc24369b143cf6dce85f0902a9731e70d66818a3a5845b296c73dd")
        );
        assert!(spec.is_jovian_active_at_timestamp(1_764_691_201));
        assert!(!spec.is_karst_active_at_timestamp(1_779_991_199));
        assert!(spec.is_karst_active_at_timestamp(1_779_991_200));
        assert!(spec.is_osaka_active_at_timestamp(1_779_991_200));
        assert_eq!(spec.fork(BaseUpgrade::Denim), ForkCondition::Timestamp(1_793_901_600));
        assert!(!bootnodes(8453).is_empty());
    }

    /// Karst adds no fork-id entry: it shares Azul's time, next to it.
    #[test]
    fn fork_id_is_bases() {
        let spec = chain_spec(8453).unwrap();
        let mut without_karst = spec.inner.clone();
        without_karst.hardforks.remove(&OpHardfork::Karst);
        let head = Head { number: 30_000_000, timestamp: 1_760_000_000, ..Default::default() };
        let ours = spec.fork_id(&head);
        let theirs = without_karst.fork_id(&head);
        assert_eq!(ours, theirs);
        assert_ne!(ours, ForkId { hash: ForkHash([0; 4]), next: 0 });
        assert_eq!(ours.next, 1_764_691_201);
        let after = spec.fork_id(&Head { number: 46_600_927, timestamp: 1_779_991_200, ..Default::default() });
        assert_eq!(after.next, 1_782_410_400);
    }
}
