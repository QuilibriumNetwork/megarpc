//! Factory wiring for Taiko EVM builders.
use evm2::{Evm, ExecutionConfig, Inspector, Precompiles, evm::DynDatabase};
use reth_evm_ethereum::EthEvmEnv;

use crate::{
    evm::{TaikoEvm, TaikoEvmExt, TaikoEvmTypes},
    handler::taiko_tx_registry,
    zk_gas::{precompile::ZkGasPrecompiles, schedule::schedule_for},
};

/// EVM environment of a Taiko block: the Taiko spec, its runtime [`evm2::Version`] (chain id,
/// gas caps and features) and the block environment.
pub type TaikoEvmEnv = EthEvmEnv<TaikoEvmTypes>;

/// A factory type for creating instances of the Taiko EVM given a certain input.
#[derive(Default, Debug, Clone, Copy)]
pub struct TaikoEvmFactory;

impl TaikoEvmFactory {
    /// Creates a new instance of an EVM.
    ///
    /// The EVM runs Taiko's transaction handlers for the spec, and on Unzen its metered
    /// instruction table, metered precompiles and a zk gas meter for the Unzen schedule.
    pub fn create_evm<'a>(&self, db: impl DynDatabase + 'a, input: TaikoEvmEnv) -> TaikoEvm<'a> {
        let EthEvmEnv { spec, version, block } = input;
        let config = ExecutionConfig::for_spec_and_version(spec, version);
        let registry = taiko_tx_registry(spec);
        let precompiles = Precompiles::<TaikoEvmTypes>::base(spec.into());
        match schedule_for(spec) {
            Some(schedule) => Evm::new_with_execution_config_and_ext(
                config,
                spec,
                block,
                registry,
                db,
                ZkGasPrecompiles::new(precompiles),
                TaikoEvmExt::new(Some(schedule)),
            ),
            None => Evm::new_with_execution_config_and_ext(
                config,
                spec,
                block,
                registry,
                db,
                precompiles,
                TaikoEvmExt::new(None),
            ),
        }
    }

    /// Creates a new instance of an EVM with an inspector.
    ///
    /// zk gas metering lives in the instruction table and the precompile provider, so the
    /// inspected EVM meters exactly like the one [`Self::create_evm`] returns.
    pub fn create_evm_with_inspector<'a, I: Inspector<TaikoEvmTypes> + 'a>(
        &self,
        db: impl DynDatabase + 'a,
        input: TaikoEvmEnv,
        inspector: I,
    ) -> TaikoEvm<'a> {
        let mut evm = self.create_evm(db, input);
        evm.set_inspector(inspector);
        evm
    }
}
