//! OP EVM environment configuration.
//!
//! Provides spec ID mapping and [`OpEvmEnv`] constructors for Optimism (megarpc: an evm2
//! environment, reth-evm-ethereum's [`EthEvmEnv`] over [`OpEvmTypes`]; upstream builds alloy-evm's
//! `EvmEnv` with revm's `CfgEnv` and `BlockEnv`).

use alloy_consensus::BlockHeader;
use alloy_op_hardforks::OpHardforks;
use alloy_primitives::{Address, B256, BlockNumber, BlockTimestamp, ChainId, U256};
use evm2::{SpecId, Version, env::BlockEnvExt};
use op_revm::{OpEvmTypes, OpSpecId};
use reth_evm_ethereum::EthEvmEnv;

/// The environment of an OP block: the OP spec, its evm2 [`Version`] (chain id, gas rules and
/// features) and the block environment.
pub type OpEvmEnv = EthEvmEnv<OpEvmTypes>;

/// Map the latest active hardfork at the given header to an [`OpSpecId`].
pub fn spec(chain_spec: impl OpHardforks, header: impl BlockHeader) -> OpSpecId {
    spec_by_timestamp_after_bedrock(chain_spec, header.timestamp())
}

/// Returns the [`OpSpecId`] at the given timestamp.
///
/// # Note
///
/// This is only intended to be used after the Bedrock, when hardforks are activated by
/// timestamp.
pub fn spec_by_timestamp_after_bedrock(chain_spec: impl OpHardforks, timestamp: u64) -> OpSpecId {
    macro_rules! check_forks {
        ($($check:ident => $spec:ident),+ $(,)?) => {
            $(
                if chain_spec.$check(timestamp) {
                    return OpSpecId::$spec;
                }
            )+
        };
    }

    // Forks must be checked newest-first. Lagoon is newer than Karst, so Lagoon is checked
    // before Karst.
    check_forks! {
        is_lagoon_active_at_timestamp => LAGOON,
        is_karst_active_at_timestamp => KARST,
        is_jovian_active_at_timestamp => JOVIAN,
        is_isthmus_active_at_timestamp => ISTHMUS,
        is_holocene_active_at_timestamp => HOLOCENE,
        is_granite_active_at_timestamp => GRANITE,
        is_fjord_active_at_timestamp => FJORD,
        is_ecotone_active_at_timestamp => ECOTONE,
        is_canyon_active_at_timestamp => CANYON,
        is_regolith_active_at_timestamp => REGOLITH,
    }

    OpSpecId::BEDROCK
}

/// The attributes of the next block that its environment needs (upstream: alloy-evm's
/// `NextEvmEnvAttributes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NextEvmEnvAttributes {
    /// The timestamp of the next block.
    pub timestamp: u64,
    /// The suggested fee recipient for the next block.
    pub suggested_fee_recipient: Address,
    /// The randomness value for the next block.
    pub prev_randao: B256,
    /// Block gas limit.
    pub gas_limit: u64,
}

/// Internal helper for constructing EVM environment from block header fields (upstream omits
/// alloy-evm's `excess_blob_gas` and `slot_number`; OP uses synthetic blob values and zero slot).
struct EvmEnvInput {
    timestamp: BlockTimestamp,
    number: BlockNumber,
    beneficiary: Address,
    mix_hash: Option<B256>,
    difficulty: U256,
    gas_limit: u64,
    base_fee_per_gas: u64,
}

impl EvmEnvInput {
    fn from_block_header(header: impl BlockHeader) -> Self {
        Self {
            timestamp: header.timestamp(),
            number: header.number(),
            beneficiary: header.beneficiary(),
            mix_hash: header.mix_hash(),
            difficulty: header.difficulty(),
            gas_limit: header.gas_limit(),
            base_fee_per_gas: header.base_fee_per_gas().unwrap_or_default(),
        }
    }

    fn for_next(
        parent: impl BlockHeader,
        attributes: NextEvmEnvAttributes,
        base_fee_per_gas: u64,
    ) -> Self {
        Self {
            timestamp: attributes.timestamp,
            number: parent.number() + 1,
            beneficiary: attributes.suggested_fee_recipient,
            mix_hash: Some(attributes.prev_randao),
            difficulty: U256::ZERO,
            gas_limit: attributes.gas_limit,
            base_fee_per_gas,
        }
    }
}

/// Create a new [`OpEvmEnv`] from a block `header`, `chain_id` and `chain_spec`.
pub fn evm_env_for_op_block(
    header: impl BlockHeader,
    chain_spec: impl OpHardforks,
    chain_id: ChainId,
) -> OpEvmEnv {
    evm_env_for_op(EvmEnvInput::from_block_header(header), chain_spec, chain_id)
}

/// Create a new [`OpEvmEnv`] from a parent block `header`, `chain_id` and `chain_spec`.
pub fn evm_env_for_op_next_block(
    header: impl BlockHeader,
    attributes: NextEvmEnvAttributes,
    base_fee_per_gas: u64,
    chain_spec: impl OpHardforks,
    chain_id: ChainId,
) -> OpEvmEnv {
    evm_env_for_op(
        EvmEnvInput::for_next(header, attributes, base_fee_per_gas),
        chain_spec,
        chain_id,
    )
}

/// Builds the environment as upstream does (from alloy-evm's `EvmEnv::for_eth`): the OP spec
/// at the block's timestamp, its Ethereum gas rules and the chain id, and from Ecotone (Cancun) a
/// synthetic blob base fee of 1 (OP blocks carry no blobs). The EIP-7825 transaction gas cap comes
/// with the Osaka-based forks' version; op-revm's deposit handler is exempt from it.
fn evm_env_for_op(input: EvmEnvInput, chain_spec: impl OpHardforks, chain_id: ChainId) -> OpEvmEnv {
    let spec = spec_by_timestamp_after_bedrock(&chain_spec, input.timestamp);
    let eth_spec = spec.into_eth_spec();
    let mut version = Version::new(eth_spec);
    version.chain_id = chain_id;

    let is_merge_active = eth_spec.enables(SpecId::MERGE);
    let block = BlockEnvExt {
        number: U256::from(input.number),
        beneficiary: input.beneficiary,
        timestamp: U256::from(input.timestamp),
        difficulty: if is_merge_active { U256::ZERO } else { input.difficulty },
        prevrandao: if is_merge_active {
            input.mix_hash.map(|hash| U256::from_be_bytes(hash.0)).unwrap_or_default()
        } else {
            U256::ZERO
        },
        gas_limit: U256::from(input.gas_limit),
        basefee: U256::from(input.base_fee_per_gas),
        // EIP-4844 blob base fee of this block, introduced in Cancun: OP's is synthetic.
        blob_basefee: if eth_spec.enables(SpecId::CANCUN) { U256::from(1) } else { U256::ZERO },
        // EIP-7843 slot number. Not yet used in the OP Stack.
        slot_num: U256::ZERO,
        ..Default::default()
    };
    EthEvmEnv { spec, version, block }
}

/// Create a new [`OpEvmEnv`] from a `payload`, `chain_id` and `chain_spec`.
#[cfg(feature = "engine")]
pub fn evm_env_for_op_payload(
    payload: &op_alloy::rpc_types_engine::OpExecutionPayload,
    chain_spec: impl OpHardforks,
    chain_id: ChainId,
) -> OpEvmEnv {
    let input = EvmEnvInput {
        timestamp: payload.timestamp(),
        number: payload.block_number(),
        beneficiary: payload.as_v1().fee_recipient,
        mix_hash: Some(payload.as_v1().prev_randao),
        difficulty: payload.as_v1().prev_randao.into(),
        gas_limit: payload.as_v1().gas_limit,
        base_fee_per_gas: payload.as_v1().base_fee_per_gas.saturating_to(),
    };
    evm_env_for_op(input, chain_spec, chain_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Header;
    use alloy_hardforks::EthereumHardfork;
    use alloy_op_hardforks::{ForkCondition, OpChainHardforks, OpHardfork};

    /// The OP fork chronology, oldest first. `Lagoon` is the newest fork.
    const FORK_CHRONOLOGY: [(OpHardfork, OpSpecId); 11] = [
        (OpHardfork::Bedrock, OpSpecId::BEDROCK),
        (OpHardfork::Regolith, OpSpecId::REGOLITH),
        (OpHardfork::Canyon, OpSpecId::CANYON),
        (OpHardfork::Ecotone, OpSpecId::ECOTONE),
        (OpHardfork::Fjord, OpSpecId::FJORD),
        (OpHardfork::Granite, OpSpecId::GRANITE),
        (OpHardfork::Holocene, OpSpecId::HOLOCENE),
        (OpHardfork::Isthmus, OpSpecId::ISTHMUS),
        (OpHardfork::Jovian, OpSpecId::JOVIAN),
        (OpHardfork::Karst, OpSpecId::KARST),
        (OpHardfork::Lagoon, OpSpecId::LAGOON),
    ];

    /// The evm2 [`SpecId`] equivalent of the given L1 hardfork, for the L1 forks that OP forks
    /// imply.
    fn eth_spec_id(l1_fork: EthereumHardfork) -> SpecId {
        match l1_fork {
            EthereumHardfork::Paris => SpecId::MERGE,
            EthereumHardfork::Shanghai => SpecId::SHANGHAI,
            EthereumHardfork::Cancun => SpecId::CANCUN,
            EthereumHardfork::Prague => SpecId::PRAGUE,
            EthereumHardfork::Osaka => SpecId::OSAKA,
            _ => panic!("not an L1 fork implied by an OP fork: {l1_fork}"),
        }
    }

    /// Pins op-revm's hand-written `OpSpecId::into_eth_spec` to the canonical OP fork → implied L1
    /// fork mapping in alloy-op-hardforks.
    #[test]
    fn op_spec_eth_base_matches_canonical_implied_l1_fork() {
        for (hardfork, spec_id) in FORK_CHRONOLOGY {
            assert_eq!(
                spec_id.into_eth_spec(),
                eth_spec_id(hardfork.implied_l1_fork()),
                "{hardfork}: OpSpecId::into_eth_spec diverges from OpHardfork::implied_l1_fork"
            );
        }
    }

    /// Every fork up to and including `FORK_CHRONOLOGY[last]` scheduled, fork `idx` at timestamp
    /// `activation(idx)` (Bedrock at block 0).
    fn chronology_hardforks(last: usize, activation: impl Fn(usize) -> u64) -> OpChainHardforks {
        let activations =
            FORK_CHRONOLOGY.iter().take(last + 1).enumerate().map(|(idx, (fork, _))| {
                let cond = if *fork == OpHardfork::Bedrock {
                    ForkCondition::Block(0)
                } else {
                    ForkCondition::Timestamp(activation(idx))
                };
                (*fork, cond)
            });
        OpChainHardforks::new(activations)
    }

    /// Every fork up to and including `FORK_CHRONOLOGY[idx]` active at timestamp 1.
    fn cumulative_hardforks(idx: usize) -> OpChainHardforks {
        chronology_hardforks(idx, |_| 1)
    }

    /// With forks activated cumulatively, the resolver returns the newest active spec.
    #[test]
    fn test_spec_resolves_newest_active_fork() {
        for (idx, (fork, expected_spec)) in FORK_CHRONOLOGY.iter().enumerate() {
            let chain = cumulative_hardforks(idx);
            let header = Header { timestamp: 1, ..Default::default() };
            assert_eq!(spec(&chain, &header), *expected_spec, "forks active up to {fork:?}");
        }
    }

    /// With every fork scheduled at `100 * idx`, a header resolves to the newest fork already
    /// active, never to one that is scheduled but still in the future (upstream's replacement for
    /// its OP Mainnet schedule test, the schedule having left alloy-op-hardforks).
    #[test]
    fn test_spec_skips_scheduled_future_forks() {
        let chain = chronology_hardforks(FORK_CHRONOLOGY.len() - 1, |idx| 100 * idx as u64);
        for (idx, window) in FORK_CHRONOLOGY.windows(2).enumerate() {
            let [(_, previous), (fork, expected)] = window else { unreachable!() };
            let activation = 100 * (idx as u64 + 1);
            let at = |timestamp| spec(&chain, &Header { timestamp, ..Default::default() });
            assert_eq!(at(activation), *expected, "{fork:?} at its activation");
            assert_eq!(at(activation - 1), *previous, "{fork:?} one second early");
        }
    }

    /// The eth base spec is non-decreasing across the OP fork chronology.
    #[test]
    fn test_eth_base_is_monotonic_across_chronology() {
        let mut prev_eth = SpecId::FRONTIER;
        for (fork, op_spec) in FORK_CHRONOLOGY {
            let eth = op_spec.into_eth_spec();
            assert!(
                eth.enables(prev_eth),
                "{fork:?} ({op_spec:?}) eth base {eth:?} < {prev_eth:?}"
            );
            prev_eth = eth;
        }
        assert_eq!(OpSpecId::KARST.into_eth_spec(), SpecId::OSAKA);
        assert_eq!(OpSpecId::LAGOON.into_eth_spec(), SpecId::OSAKA);
    }

    /// EIP-7825's transaction gas cap applies from the Osaka-based forks (Karst) on: each OP fork
    /// takes the cap of its Ethereum base.
    #[test]
    fn osaka_forks_have_the_tx_gas_limit_cap() {
        assert_eq!(Version::new(SpecId::OSAKA).tx_gas_limit_cap, 1 << 24);
        assert!(Version::new(SpecId::PRAGUE).tx_gas_limit_cap > 1 << 24);
        for (idx, (fork, op_spec)) in FORK_CHRONOLOGY.iter().enumerate() {
            let chain = cumulative_hardforks(idx);
            let header = Header { timestamp: 1, gas_limit: 60_000_000, ..Default::default() };
            let env = evm_env_for_op_block(&header, &chain, 10);
            let expected = if op_spec.into_eth_spec().enables(SpecId::OSAKA) {
                Version::new(SpecId::OSAKA).tx_gas_limit_cap
            } else {
                Version::new(SpecId::PRAGUE).tx_gas_limit_cap
            };
            assert_eq!(
                env.version.tx_gas_limit_cap, expected,
                "forks active up to {fork:?} ({op_spec:?})",
            );
            assert_eq!(env.version.chain_id, 10);
        }
    }

    /// The blob base fee is pinned to one from Ecotone on (upstream's
    /// `evm_env_for_op_next_block_pins_blob_gasprice_to_one`), and the block fields come from the
    /// header.
    #[test]
    fn the_env_carries_the_header_and_a_synthetic_blob_base_fee() {
        for (idx, (fork, op_spec)) in FORK_CHRONOLOGY.iter().enumerate() {
            let chain = cumulative_hardforks(idx);
            let header = Header {
                number: 7,
                timestamp: 1,
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(9),
                beneficiary: Address::repeat_byte(1),
                mix_hash: B256::repeat_byte(2),
                ..Default::default()
            };
            let env = evm_env_for_op_block(&header, &chain, 10);
            assert_eq!(env.spec, *op_spec);
            let expected_blob_basefee =
                if op_spec.into_eth_spec().enables(SpecId::CANCUN) { 1 } else { 0 };
            assert_eq!(env.block.blob_basefee, U256::from(expected_blob_basefee), "{fork:?}");
            assert_eq!(env.block.number, U256::from(7));
            assert_eq!(env.block.basefee, U256::from(9));
            assert_eq!(env.block.gas_limit, U256::from(30_000_000));
            assert_eq!(env.block.beneficiary, Address::repeat_byte(1));
            assert_eq!(env.block.prevrandao, U256::from_be_bytes(B256::repeat_byte(2).0));
            assert_eq!(env.block.difficulty, U256::ZERO);
        }
    }
}
