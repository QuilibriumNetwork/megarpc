//! Mantle's chain spec for the node (mantle-xyz/reth's `mantle-reth/crates/chainspec`, MIT OR
//! Apache-2.0): Mantle's forks onto OP's and Ethereum's in mantle-reth's order (Skadi brings
//! Shanghai, Cancun, Prague, Ecotone and Isthmus; Limb brings Osaka; Arsia brings OP's Fjord,
//! Granite, Holocene and Jovian), with the anchor block as the genesis the node starts from.
//!
//! Two departures from mantle-reth's spec, both keeping op-reth's generic rules on Mantle's:
//!
//! - Canyon is left out. mantle-reth schedules it at Arsia, but Mantle never deploys Canyon's
//!   Create2Deployer, never versions deposit receipts, and always strips deposit nonces from the
//!   receipts root (op-reth strips them only before Canyon). Canyon's other rules are Shanghai's
//!   (from Skadi here) and its EIP-1559 denominator, which Mantle's constant base fee parameters
//!   don't use. Canyon shares Arsia's timestamp with Fjord, so the fork id is unchanged.
//! - The genesis is the anchor: mantle-reth's database identity is a synthetic block zero, and its
//!   `init-state --without-evm` writes the anchor over placeholder heights, which megarpc's state
//!   import does too (see [`crate::launch`]).

use std::sync::Arc;

use alloy_consensus::Header;
use alloy_genesis::{ChainConfig, Genesis};
use alloy_hardforks::{EthereumHardfork, ForkCondition, Hardfork};
use alloy_op_hardforks::OpHardfork;
use alloy_primitives::U256;
use reth_chainspec::{BaseFeeParams, BaseFeeParamsKind, ChainHardforks, ChainSpec};
use reth_optimism_chainspec::OpChainSpec;
use reth_primitives_traits::SealedHeader;

use crate::evm::spec::{MAINNET_ARSIA, MantleSchedule};
use crate::executor::{MANTLE_MAINNET, MANTLE_SEPOLIA};

/// Mantle's own forks; in the fork id only (each shares its activation with OP's or Ethereum's).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MantleHardfork {
    Skadi,
    Limb,
    Arsia,
}

impl Hardfork for MantleHardfork {
    fn name(&self) -> &'static str {
        match self {
            Self::Skadi => "Skadi",
            Self::Limb => "Limb",
            Self::Arsia => "Arsia",
        }
    }
}

/// Mainnet's forks in mantle-reth's order (`MANTLE_MAINNET_HARDFORKS`), without Canyon.
pub fn mainnet_hardforks() -> ChainHardforks {
    hardforks(MantleSchedule::MAINNET)
}

/// A Mantle chain's forks in mantle-reth's order (`MANTLE_MAINNET_HARDFORKS`,
/// `MANTLE_SEPOLIA_HARDFORKS`: the same order), without Canyon.
pub fn hardforks(schedule: MantleSchedule) -> ChainHardforks {
    let MantleSchedule { skadi, limb, arsia, .. } = schedule;
    let at = ForkCondition::Timestamp;
    let block0 = ForkCondition::Block(0);
    ChainHardforks::new(vec![
        (EthereumHardfork::Frontier.boxed(), block0),
        (EthereumHardfork::Homestead.boxed(), block0),
        (EthereumHardfork::Tangerine.boxed(), block0),
        (EthereumHardfork::SpuriousDragon.boxed(), block0),
        (EthereumHardfork::Byzantium.boxed(), block0),
        (EthereumHardfork::Constantinople.boxed(), block0),
        (EthereumHardfork::Petersburg.boxed(), block0),
        (EthereumHardfork::Istanbul.boxed(), block0),
        (EthereumHardfork::MuirGlacier.boxed(), block0),
        (EthereumHardfork::Berlin.boxed(), block0),
        (EthereumHardfork::London.boxed(), block0),
        (EthereumHardfork::ArrowGlacier.boxed(), block0),
        (EthereumHardfork::GrayGlacier.boxed(), block0),
        (
            EthereumHardfork::Paris.boxed(),
            ForkCondition::TTD { activation_block_number: 0, fork_block: Some(0), total_difficulty: U256::ZERO },
        ),
        (OpHardfork::Bedrock.boxed(), block0),
        (OpHardfork::Regolith.boxed(), at(0)),
        (EthereumHardfork::Shanghai.boxed(), at(skadi)),
        (OpHardfork::Ecotone.boxed(), at(skadi)),
        (EthereumHardfork::Cancun.boxed(), at(skadi)),
        (EthereumHardfork::Prague.boxed(), at(skadi)),
        (OpHardfork::Isthmus.boxed(), at(skadi)),
        (MantleHardfork::Skadi.boxed(), at(skadi)),
        (MantleHardfork::Limb.boxed(), at(limb)),
        (EthereumHardfork::Osaka.boxed(), at(limb)),
        (OpHardfork::Fjord.boxed(), at(arsia)),
        (OpHardfork::Granite.boxed(), at(arsia)),
        (OpHardfork::Holocene.boxed(), at(arsia)),
        (OpHardfork::Jovian.boxed(), at(arsia)),
        (MantleHardfork::Arsia.boxed(), at(arsia)),
    ])
}

/// Mantle mainnet's spec, starting from `anchor` (a v2 block, whose state the node imports). The genesis carries no allocation: the state comes from the import.
pub fn mainnet_spec(anchor: SealedHeader<Header>) -> Arc<OpChainSpec> {
    spec(MANTLE_MAINNET, anchor)
}

/// Mantle mainnet's or Mantle Sepolia's spec, starting from `anchor` (a v2 block).
pub fn spec(chain_id: u64, anchor: SealedHeader<Header>) -> Arc<OpChainSpec> {
    let schedule = MantleSchedule::of(chain_id);
    let MantleSchedule { skadi, limb, .. } = schedule;
    let header = anchor.header();
    let config = ChainConfig {
        chain_id,
        homestead_block: Some(0),
        eip150_block: Some(0),
        eip155_block: Some(0),
        eip158_block: Some(0),
        byzantium_block: Some(0),
        constantinople_block: Some(0),
        petersburg_block: Some(0),
        istanbul_block: Some(0),
        muir_glacier_block: Some(0),
        berlin_block: Some(0),
        london_block: Some(0),
        arrow_glacier_block: Some(0),
        gray_glacier_block: Some(0),
        merge_netsplit_block: Some(0),
        shanghai_time: Some(skadi),
        cancun_time: Some(skadi),
        prague_time: Some(skadi),
        osaka_time: Some(limb),
        terminal_total_difficulty: Some(U256::ZERO),
        terminal_total_difficulty_passed: true,
        ..Default::default()
    };
    let genesis = Genesis {
        config,
        nonce: header.nonce.into(),
        timestamp: header.timestamp,
        extra_data: header.extra_data.clone(),
        gas_limit: header.gas_limit,
        difficulty: header.difficulty,
        mix_hash: header.mix_hash,
        coinbase: header.beneficiary,
        base_fee_per_gas: header.base_fee_per_gas.map(u128::from),
        excess_blob_gas: header.excess_blob_gas,
        blob_gas_used: header.blob_gas_used,
        number: Some(header.number),
        parent_hash: Some(header.parent_hash),
        ..Default::default()
    };
    Arc::new(OpChainSpec {
        inner: ChainSpec {
            chain: chain_id.into(),
            genesis_header: anchor,
            genesis,
            hardforks: hardforks(schedule),
            paris_block_and_final_difficulty: Some((0, U256::ZERO)),
            // (mantle-reth's: 8 and 2, Ethereum's, until Arsia's header-borne parameters)
            base_fee_params: BaseFeeParamsKind::Constant(BaseFeeParams::ethereum()),
            prune_delete_limit: 10_000,
            ..Default::default()
        },
    })
}

/// Mantle mainnet's rollup config for kona: mantle-xyz/networks `mainnet/rollup.json` (MIT; the
/// v2 migration's genesis, the batcher, inbox, portal and system config) with every OP fork at
/// Arsia, as Mantle's op-node aligns them for derivation (`AlignOpWithMantle`; mantle-reth's
/// execution mapping in [`mainnet_hardforks`] puts Ecotone and Isthmus at Skadi instead: Bedrock's
/// L1 info, pre-Ecotone gas-config updates and singular batches hold until Arsia), and Ethereum's
/// EIP-1559 parameters (8 and 2) as the defaults. kona takes Skadi's exceptions (the withdrawals
/// list, the parent beacon root, 7702 transactions) and Everest's blob format from
/// `kona_protocol::mantle`.
pub fn mainnet_rollup_config() -> kona_genesis::RollupConfig {
    use alloy_primitives::{address, b256};
    use kona_genesis::{BaseFeeConfig, ChainGenesis, HardForkConfig, RollupConfig, SystemConfig};
    let at = |t: u64| Some(t);
    RollupConfig {
        genesis: ChainGenesis {
            l1: alloy_eips::BlockNumHash {
                number: 19_437_305,
                hash: b256!("0x614050145039f11a778f1bd3c85ce2c1f3989492dbc544911fab9a7247e81ca4"),
            },
            l2: alloy_eips::BlockNumHash {
                number: 61_171_946,
                hash: b256!("0xf70a2270b05820a2b335e70ab9ce91e42e15f50d82db73d9c63085711b312fc8"),
            },
            l2_time: 1_710_468_791,
            system_config: Some(SystemConfig {
                batcher_address: address!("0x2f40d796917ffb642bd2e2bdd2c762a5e40fd749"),
                overhead: U256::from(0xbc),
                scalar: U256::from(0x2710),
                gas_limit: 200_000_000_000,
                ..Default::default()
            }),
        },
        block_time: 2,
        max_sequencer_drift: 600,
        seq_window_size: 3600,
        channel_timeout: 300,
        l1_chain_id: 1,
        l2_chain_id: MANTLE_MAINNET.into(),
        hardforks: HardForkConfig {
            regolith_time: at(0),
            canyon_time: at(MAINNET_ARSIA),
            delta_time: at(MAINNET_ARSIA),
            ecotone_time: at(MAINNET_ARSIA),
            fjord_time: at(MAINNET_ARSIA),
            granite_time: at(MAINNET_ARSIA),
            holocene_time: at(MAINNET_ARSIA),
            isthmus_time: at(MAINNET_ARSIA),
            jovian_time: at(MAINNET_ARSIA),
            ..Default::default()
        },
        batch_inbox_address: address!("0xFFEEDDCcBbAA0000000000000000000000000000"),
        deposit_contract_address: address!("0xc54cb22944f2be476e02decfcd7e3e7d3e15a8fb"),
        l1_system_config_address: address!("0x427ea0710fa5252057f0d88274f7aeb308386caf"),
        chain_op_config: BaseFeeConfig { eip1559_elasticity: 2, eip1559_denominator: 8, eip1559_denominator_canyon: 8 },
        ..Default::default()
    }
}

/// Mantle Sepolia's rollup config for kona: mantle-xyz/networks `sepolia/rollup.json` (MIT: its v2
/// genesis, block 325,709; the batcher, inbox, portal and system config) with every OP fork at
/// Sepolia's Arsia, as [`mainnet_rollup_config`].
pub fn sepolia_rollup_config() -> kona_genesis::RollupConfig {
    use alloy_primitives::{address, b256};
    use kona_genesis::{BaseFeeConfig, ChainGenesis, HardForkConfig, RollupConfig, SystemConfig};
    let arsia = Some(MantleSchedule::SEPOLIA.arsia);
    RollupConfig {
        genesis: ChainGenesis {
            l1: alloy_eips::BlockNumHash {
                number: 4_858_225,
                hash: b256!("0x041dea101b3d09fee3dc566c9de820eca07d9d0e951853257c64c79fe4b90f25"),
            },
            l2: alloy_eips::BlockNumHash {
                number: 325_709,
                hash: b256!("0x227de3c9c89eb8b8f88a26a06abe125c0d9c7a95a8213f7c83d098e7391bbde6"),
            },
            l2_time: 1_702_194_288,
            system_config: Some(SystemConfig {
                batcher_address: address!("0x5fb5139834df283b6a4bd7267952f3ea21a573f4"),
                overhead: U256::from(0x834),
                scalar: U256::from(0xf4240),
                gas_limit: 1_125_899_906_842_624,
                ..Default::default()
            }),
        },
        block_time: 2,
        max_sequencer_drift: 600,
        seq_window_size: 3600,
        channel_timeout: 300,
        l1_chain_id: 11_155_111,
        l2_chain_id: MANTLE_SEPOLIA.into(),
        hardforks: HardForkConfig {
            regolith_time: Some(0),
            canyon_time: arsia,
            delta_time: arsia,
            ecotone_time: arsia,
            fjord_time: arsia,
            granite_time: arsia,
            holocene_time: arsia,
            isthmus_time: arsia,
            jovian_time: arsia,
            ..Default::default()
        },
        batch_inbox_address: address!("0xFFEEDDCcBbAA0000000000000000000000000000"),
        deposit_contract_address: address!("0xb3db4bd5bc225930ed674494f9a4f6a11b8efbc8"),
        l1_system_config_address: address!("0x04b34526c91424e955d13c7226bc4385e57e6706"),
        chain_op_config: BaseFeeConfig { eip1559_elasticity: 2, eip1559_denominator: 8, eip1559_denominator_canyon: 8 },
        ..Default::default()
    }
}

/// A Mantle chain's rollup config for kona.
pub fn rollup_config(chain_id: u64) -> Option<kona_genesis::RollupConfig> {
    match chain_id {
        MANTLE_MAINNET => Some(mainnet_rollup_config()),
        MANTLE_SEPOLIA => Some(sepolia_rollup_config()),
        _ => None,
    }
}

/// A Mantle chain's L1 chain config for derivation (kona's registry: Ethereum mainnet's or
/// Sepolia's); kona's Mantle branch pins Arsia's blob schedule on mainnet's.
pub fn l1_config(chain_id: u64) -> Option<kona_genesis::L1ChainConfig> {
    let l1 = rollup_config(chain_id)?.l1_chain_id;
    kona_registry::L1_CONFIGS.get(&l1).cloned()
}

/// Ethereum mainnet's chain config for Mantle mainnet's derivation (kona's registry). Arsia's L1 info
/// deposits compute the blob base fee with Prague's schedule until Elysium (no Osaka or BPO forks,
/// after mantle-xyz/kona "Blob fee parameters"); kona's Mantle branch pins it
/// (`kona_protocol::mantle::l1_info_chain_config`).
pub fn mainnet_l1_config() -> Option<kona_genesis::L1ChainConfig> {
    kona_registry::L1_CONFIGS.get(&1).cloned()
}

#[cfg(test)]
mod tests {
    use reth_chainspec::{EthChainSpec, EthereumHardforks};
    use reth_optimism_forks::OpHardforks;

    use super::*;
    use crate::evm::spec::{MAINNET_LIMB, MAINNET_SKADI};

    fn anchor() -> SealedHeader<Header> {
        SealedHeader::seal_slow(Header { number: 90_000_000, timestamp: MAINNET_SKADI + 1_000, ..Default::default() })
    }

    #[test]
    fn mantles_rollup_config() {
        let rollup = mainnet_rollup_config();
        assert!(rollup.is_jovian_active(MAINNET_ARSIA) && !rollup.is_jovian_active(MAINNET_ARSIA - 1));
        // derivation's OP forks all come with Arsia; Skadi's exceptions are kona's
        assert!(!rollup.is_ecotone_active(MAINNET_ARSIA - 1) && rollup.is_ecotone_active(MAINNET_ARSIA));
        assert!(!rollup.is_isthmus_active(MAINNET_ARSIA - 1));
        assert_eq!(kona_protocol::mantle::skadi_time(5000), Some(MAINNET_SKADI));
        assert!(kona_protocol::mantle::everest_time(5000).unwrap() < MAINNET_SKADI);
        let l1 = mainnet_l1_config().unwrap();
        assert!(l1.osaka_time.is_some());
        // pinned to Prague's blob schedule from Arsia (after its first block) while Elysium is unscheduled
        let pinned = kona_protocol::mantle::l1_info_chain_config(&l1, &rollup, MAINNET_ARSIA + 2);
        assert!(pinned.osaka_time.is_none() && pinned.bpo1_time.is_none());
        assert!(kona_protocol::mantle::elysium_time(5000).is_none());
    }

    #[test]
    fn mantle_sepolias_configs() {
        use crate::evm::spec::{SEPOLIA_ARSIA, SEPOLIA_LIMB, SEPOLIA_SKADI};
        let rollup = rollup_config(MANTLE_SEPOLIA).unwrap();
        assert_eq!((rollup.l1_chain_id, rollup.genesis.l2.number), (11_155_111, 325_709));
        assert!(rollup.is_jovian_active(SEPOLIA_ARSIA) && !rollup.is_ecotone_active(SEPOLIA_ARSIA - 1));
        assert_eq!(l1_config(MANTLE_SEPOLIA).unwrap().chain_id, 11_155_111);
        // Sepolia's L1 isn't pinned (op-node pins Ethereum mainnet's alone)
        let l1 = l1_config(MANTLE_SEPOLIA).unwrap();
        let used = kona_protocol::mantle::l1_info_chain_config(&l1, &rollup, SEPOLIA_ARSIA + 2);
        assert_eq!(used.osaka_time, l1.osaka_time);
        let anchor = SealedHeader::seal_slow(Header { number: 30_000_000, timestamp: SEPOLIA_SKADI, ..Default::default() });
        let spec = spec(MANTLE_SEPOLIA, anchor);
        assert_eq!(spec.chain().id(), MANTLE_SEPOLIA);
        assert!(spec.is_prague_active_at_timestamp(SEPOLIA_SKADI) && !spec.is_prague_active_at_timestamp(SEPOLIA_SKADI - 1));
        assert!(spec.is_osaka_active_at_timestamp(SEPOLIA_LIMB) && !spec.is_osaka_active_at_timestamp(SEPOLIA_LIMB - 1));
        assert!(spec.is_jovian_active_at_timestamp(SEPOLIA_ARSIA) && !spec.is_jovian_active_at_timestamp(SEPOLIA_ARSIA - 1));
    }

    #[test]
    fn mantles_forks_land_on_ops() {
        let spec = mainnet_spec(anchor());
        assert_eq!(spec.chain().id(), 5000);
        assert!(spec.is_prague_active_at_timestamp(MAINNET_SKADI));
        assert!(!spec.is_prague_active_at_timestamp(MAINNET_SKADI - 1));
        assert!(spec.is_isthmus_active_at_timestamp(MAINNET_SKADI));
        assert!(spec.is_osaka_active_at_timestamp(MAINNET_LIMB));
        assert!(spec.is_jovian_active_at_timestamp(MAINNET_ARSIA));
        assert!(!spec.is_holocene_active_at_timestamp(MAINNET_ARSIA - 1));
        // (Canyon never: deposit nonces leave the receipts root throughout)
        assert!(!spec.is_canyon_active_at_timestamp(u64::MAX));
        assert_eq!(spec.genesis_header().number, 90_000_000);
        assert_eq!(spec.genesis_hash(), anchor().hash());
    }
}
