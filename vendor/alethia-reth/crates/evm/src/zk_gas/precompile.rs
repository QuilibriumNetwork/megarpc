//! Precompile-side zk gas metering.

use alloy_primitives::Address;
use evm2::{
    PrecompileError,
    evm::{
        PrewarmSet,
        precompile::{PrecompileOutput, PrecompileProvider},
    },
    interpreter::{GasTracker, Message},
    precompiles::{MovePrecompileError, PrecompileId},
};

use crate::evm::{TaikoEvm, TaikoEvmTypes};

use super::ZkGasLimitError;

/// Precompile provider that charges every precompile execution to the EVM's zk gas meter.
///
/// The charge is the precompile's multiplier, keyed by the address it was dispatched at, times
/// the gas it used. As in revm, where a precompile that halts consumes its whole gas limit, a halt
/// is charged the full limit. A charge that exceeds the block budget aborts the transaction with
/// [`ZkGasLimitError`]. Without a meter (pre-Unzen) the provider only delegates.
#[derive(Debug, Clone)]
pub struct ZkGasPrecompiles<P> {
    /// The precompiles that execute the calls.
    inner: P,
}

impl<P> ZkGasPrecompiles<P> {
    /// Wraps `inner` with zk gas metering.
    pub const fn new(inner: P) -> Self {
        Self { inner }
    }

    /// Returns the wrapped precompiles.
    pub const fn inner(&self) -> &P {
        &self.inner
    }
}

impl<P: PrecompileProvider<TaikoEvmTypes>> PrecompileProvider<TaikoEvmTypes> for ZkGasPrecompiles<P> {
    /// Returns the wrapped provider's addresses.
    fn addresses(&self) -> Vec<Address> {
        self.inner.addresses()
    }

    /// Warms the wrapped provider's addresses.
    fn warm_addresses(&self, warm: &mut PrewarmSet) {
        self.inner.warm_addresses(warm);
    }

    /// Returns the wrapped provider's addresses and identifiers.
    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        self.inner.precompile_ids()
    }

    /// Returns whether the wrapped provider has a precompile at `address`.
    fn contains(&self, address: &Address) -> bool {
        self.inner.contains(address)
    }

    /// Relocates the wrapped provider's precompiles.
    fn move_precompiles(&mut self, moves: &[(Address, Address)]) -> Result<(), MovePrecompileError> {
        self.inner.move_precompiles(moves)
    }

    /// Executes the precompile and charges the gas it used to the zk gas meter.
    fn execute(
        &mut self,
        evm: &mut TaikoEvm<'_>,
        message: &Message<TaikoEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<Result<PrecompileOutput, PrecompileError>> {
        let result = self.inner.execute(evm, message, gas)?;
        // The same classification evm2 applies to the result: a precompile that reports more gas
        // than its limit, or halts, consumes the whole limit. Database and fatal errors abort the
        // transaction, so they are not charged.
        let gas_used = match &result {
            Ok(_) | Err(PrecompileError::Revert(_)) if gas.remaining() > message.gas_limit => Some(message.gas_limit),
            Ok(_) | Err(PrecompileError::Revert(_)) => Some(message.gas_limit - gas.remaining()),
            Err(PrecompileError::Halt(_)) => Some(message.gas_limit),
            Err(PrecompileError::Database(_) | PrecompileError::Fatal(_)) => None,
        };
        if let Some(gas_used) = gas_used
            && let Some(meter) = evm.ext_mut().zk_gas_meter.as_mut()
            && meter.charge_precompile(&message.call_target, gas_used).is_err()
        {
            return Some(Err(PrecompileError::fatal(ZkGasLimitError)));
        }
        Some(result)
    }
}
