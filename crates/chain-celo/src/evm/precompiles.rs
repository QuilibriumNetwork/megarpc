//! Celo's precompiles: OP's table and the transfer precompile (celo-revm's `precompiles.rs` and
//! `precompiles/transfer.rs`, celo-kona `main`, MIT).
//!
//! The transfer precompile (`0xfd`, 9,000 gas) is token duality's: CELO's ERC-20 calls it to move
//! native balance. Only that contract may call it, never statically, with `from`, `to` and
//! `value` as three words. Before Jovian it leaves `from` and `to` as warm or cold as they were;
//! from Jovian they're warm after it.

use std::borrow::Cow;

use alloy_primitives::{Address, U256};
use evm2::evm::precompile::{PrecompileOutput, PrecompileProvider};
use evm2::interpreter::{GasTracker, Message};
use evm2::precompiles::{PrecompileError, PrecompileHalt, PrecompileId, Precompiles};
use op_revm::{OpEvmTypes, OpSpecId};

/// The transfer precompile's address (`0xff - 2`).
pub const TRANSFER_ADDRESS: Address = Address::with_last_byte(0xfd);
/// The transfer precompile's gas.
pub const TRANSFER_GAS_COST: u64 = 9_000;

/// OP's precompiles and the transfer precompile.
#[derive(Debug)]
pub struct CeloPrecompiles {
    table: Precompiles<OpEvmTypes>,
    jovian: bool,
    celo_token: Address,
}

impl CeloPrecompiles {
    pub fn new(spec: OpSpecId, celo_token: Address) -> Self {
        Self { table: op_revm::op_precompiles(spec), jovian: spec.is_enabled_in(OpSpecId::JOVIAN), celo_token }
    }
}

fn halt(reason: &'static str) -> PrecompileError {
    PrecompileError::Halt(PrecompileHalt::Other(Cow::Borrowed(reason)))
}

impl CeloPrecompiles {
    fn transfer(
        &self,
        evm: &mut evm2::Evm<'_, OpEvmTypes>,
        message: &Message<OpEvmTypes>,
        gas: &mut GasTracker,
    ) -> Result<PrecompileOutput, PrecompileError> {
        if message.is_static() {
            return Err(halt("transfer precompile cannot be called in static context"));
        }
        if gas.remaining() < TRANSFER_GAS_COST {
            return Err(PrecompileError::Halt(PrecompileHalt::OutOfGas));
        }
        if message.caller != self.celo_token {
            return Err(halt("invalid caller for transfer precompile"));
        }
        let input = evm.message_input(message);
        if input.len() != 96 {
            return Err(halt("invalid input length"));
        }
        let from = Address::from_slice(&input[12..32]);
        let to = Address::from_slice(&input[44..64]);
        let value = U256::from_be_slice(&input[64..96]);
        let state = evm.state_mut();
        let moved = state.transfer(&from, &to, &value)?;
        if self.jovian {
            // (revm's journal loads leave them warm; before Jovian celo-revm restored the cold)
            state.account(&from)?.warm();
            state.account(&to)?.warm();
        }
        if !moved {
            return Err(PrecompileError::Halt(PrecompileHalt::Other(Cow::Owned(format!(
                "transfer error occurred: insufficient balance of {from} for {value}"
            )))));
        }
        gas.spend(TRANSFER_GAS_COST).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
        Ok(PrecompileOutput::new(Default::default()))
    }
}

impl PrecompileProvider<OpEvmTypes> for CeloPrecompiles {
    fn addresses(&self) -> Vec<Address> {
        let mut addresses = self.table.addresses();
        addresses.push(TRANSFER_ADDRESS);
        addresses
    }

    fn warm_addresses(&self, warm: &mut evm2::evm::PrewarmSet) {
        self.table.warm_addresses(warm);
        warm.warm(&TRANSFER_ADDRESS);
    }

    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        let mut ids = self.table.precompile_ids();
        ids.push((TRANSFER_ADDRESS, PrecompileId::Custom("CeloTransfer".into())));
        ids
    }

    fn contains(&self, address: &Address) -> bool {
        *address == TRANSFER_ADDRESS || self.table.contains(address)
    }

    fn move_precompiles(&mut self, moves: &[(Address, Address)]) -> Result<(), evm2::precompiles::MovePrecompileError> {
        self.table.move_precompiles(moves)
    }

    fn execute(
        &mut self,
        evm: &mut evm2::Evm<'_, OpEvmTypes>,
        message: &Message<OpEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<Result<PrecompileOutput, PrecompileError>> {
        if message.call_target == TRANSFER_ADDRESS {
            return Some(self.transfer(evm, message, gas));
        }
        self.table.execute(evm, message, gas)
    }
}
