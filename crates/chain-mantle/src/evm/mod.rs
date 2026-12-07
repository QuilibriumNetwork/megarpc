//! Mantle's EVM: megarpc's OP EVM (op-revm on evm2) with Mantle's handlers ([`handler`]), its
//! L1 info and fees ([`l1`]), BVM_ETH ([`bvm_eth`]), meta transactions before Everest
//! ([`meta_tx`]), and each era's Ethereum rules and precompiles ([`spec`]), kept in the EVM's
//! chain state ([`MantleState`]).

pub mod bvm_eth;
pub mod handler;
pub mod l1;
pub mod meta_tx;
pub mod spec;

use evm2::{ExecutionConfig, env::BlockEnv, evm::DynDatabase};
use op_revm::{ChainState, OpEvm, OpEvmExt, OpEvmTypes};

use l1::MantleL1Info;
use spec::MantleSpec;

/// Mantle's per-EVM state: the era, the L1 info, and the block's upgrades that aren't eras:
/// whether the L2ProxyAdmin owner upgrade is active (op-geth's `IsProxyOwnerUpgrade`), the BVM_ETH
/// mint upgrade's, and the meta transactions' rules.
#[derive(Clone, Debug)]
pub struct MantleState {
    pub spec: MantleSpec,
    pub l1: MantleL1Info,
    pub proxy_owner_upgrade: bool,
    pub bvm_eth_mint_upgrade: bool,
    pub meta_tx: MetaTxRules,
}

/// The meta transaction rules of a block (op-geth's `IsMetaTxV2`, `IsMetaTxV3`, and Everest's
/// `ErrMetaTxDisabled`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MetaTxRules {
    pub v2: bool,
    pub v3: bool,
    pub disabled: bool,
}

impl MetaTxRules {
    /// The rules on the chain with `schedule` at `timestamp`.
    pub const fn at(schedule: spec::MantleSchedule, timestamp: u64) -> Self {
        Self {
            v2: timestamp >= schedule.meta_tx_v2,
            v3: timestamp >= schedule.meta_tx_v3,
            disabled: timestamp >= schedule.everest,
        }
    }
}

impl ChainState for MantleState {
    fn clone_box(&self) -> Box<dyn ChainState> {
        Box::new(self.clone())
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }
}

pub fn mantle_state<'e>(host: &'e OpEvm<'_>) -> Option<&'e MantleState> {
    host.ext().chain::<MantleState>()
}

pub fn mantle_state_mut<'e>(host: &'e mut OpEvm<'_>) -> Option<&'e mut MantleState> {
    host.ext_mut().chain_mut::<MantleState>()
}

/// A Mantle EVM for `spec` on chain `chain_id`.
pub fn mantle_evm<'a>(chain_id: u64, spec: MantleSpec, block: BlockEnv<OpEvmTypes>, db: impl DynDatabase + 'a) -> OpEvm<'a> {
    let op_spec = spec.op_spec();
    let timestamp: u64 = block.timestamp.saturating_to();
    let schedule = spec::MantleSchedule::of(chain_id);
    let state = MantleState {
        spec,
        l1: MantleL1Info::default(),
        proxy_owner_upgrade: schedule.proxy_owner_upgrade.is_some_and(|t| timestamp >= t),
        bvm_eth_mint_upgrade: timestamp >= schedule.bvm_eth_mint_upgrade,
        meta_tx: MetaTxRules::at(schedule, timestamp),
    };
    let ext = OpEvmExt {
        chain: Some(Box::new(state)),
        ..OpEvmExt::default()
    };
    OpEvm::new_with_execution_config_and_ext(
        ExecutionConfig::for_spec_and_version(op_spec, spec.version(chain_id)),
        op_spec,
        block,
        handler::mantle_tx_registry(spec.eth_spec()),
        db,
        spec.precompiles(),
        ext,
    )
}
