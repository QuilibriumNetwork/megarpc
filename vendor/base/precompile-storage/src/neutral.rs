//! Engine-neutral precompile boundary types.
//!
//! Base-owned equivalents of the execution-engine types that surface at the
//! precompile boundary: the precompile result/output/error/halt types and the
//! `AccountInfo`/`Bytecode` state types read and written by native precompiles.
//!
//! The enshrined precompile logic (b20, policy, nonce, tx-context) is written
//! against these types instead of naming `revm` directly, so the same logic can
//! be reused across execution engines. This module is the single place that
//! knows how to convert a base type into a concrete engine type (megarpc: evm2's, in
//! [`PrecompileOutput::into_evm2`], in place of upstream's `revm` conversions).

use alloc::string::String;
use core::result;

use alloy_primitives::{B256, Bytes, KECCAK256_EMPTY as KECCAK_EMPTY, U256};

/// Engine-neutral account information.
///
/// Mirrors the fields the enshrined precompiles read; the closure callbacks in
/// [`crate::StorageCtx`] only observe `balance`, `nonce`, `code_hash`, and
/// [`AccountInfo::is_empty_code_hash`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountInfo {
    /// Account balance.
    pub balance: U256,
    /// Account nonce.
    pub nonce: u64,
    /// Hash of the account bytecode, or [`KECCAK_EMPTY`] for an empty account.
    pub code_hash: B256,
}

impl Default for AccountInfo {
    fn default() -> Self {
        Self { balance: U256::ZERO, nonce: 0, code_hash: KECCAK_EMPTY }
    }
}

impl AccountInfo {
    /// Returns true if the code hash is the Keccak256 hash of the empty string.
    ///
    /// Matches `revm`'s `AccountInfo::is_empty_code_hash`.
    pub fn is_empty_code_hash(&self) -> bool {
        self.code_hash == KECCAK_EMPTY
    }
}

impl From<&Self> for AccountInfo {
    fn from(value: &Self) -> Self {
        value.clone()
    }
}

/// Non-fatal precompile halt reason.
///
/// Neutral enshrined logic only ever halts with [`PrecompileHalt::OutOfGas`];
/// the stock-crypto precompile wrappers keep using the engine's own halt enum
/// directly.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PrecompileHalt {
    /// The precompile ran out of gas.
    OutOfGas,
}

/// Status of a precompile execution.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PrecompileStatus {
    /// Precompile executed successfully.
    Success,
    /// Precompile reverted (non-fatal, returns remaining gas).
    Revert,
    /// Precompile halted with a specific reason.
    Halt(PrecompileHalt),
}

/// Fatal precompile error that halts EVM execution.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PrecompileError {
    /// Unrecoverable error that halts EVM execution.
    Fatal(String),
}

/// Rich precompile execution output with gas accounting and status support.
///
/// Field-for-field mirror of `revm`'s `PrecompileOutput` so the [`From`]
/// conversion is a plain copy and neutralizing the shared logic preserves
/// behavior exactly, including the EIP-8037 state-gas accounting fields.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PrecompileOutput {
    /// Status of the precompile execution.
    pub status: PrecompileStatus,
    /// Regular gas used by the precompile.
    pub gas_used: u64,
    /// Gas refunded by the precompile.
    pub gas_refunded: i64,
    /// State gas used by the precompile.
    pub state_gas_used: i64,
    /// State gas drawn from regular gas because the reservoir was empty.
    pub state_gas_spilled: u64,
    /// Reservoir gas for EIP-8037.
    pub reservoir: u64,
    /// Output bytes.
    pub bytes: Bytes,
}

impl PrecompileOutput {
    /// Returns a new successful precompile output.
    ///
    /// `reservoir` is the EIP-8037 state-gas reservoir field; Base's call sites
    /// (`StorageCtx::success_output`, `IntoPrecompileResult::into_precompile_result`)
    /// pass the transaction's cumulative state gas here, matching the field the
    /// engine's frame handler reads. The name mirrors the underlying engine type.
    pub const fn new(gas_used: u64, bytes: Bytes, reservoir: u64) -> Self {
        Self {
            status: PrecompileStatus::Success,
            gas_used,
            gas_refunded: 0,
            state_gas_used: 0,
            state_gas_spilled: 0,
            reservoir,
            bytes,
        }
    }

    /// Returns a new halted precompile output with the given halt reason.
    pub const fn halt(reason: PrecompileHalt, reservoir: u64) -> Self {
        Self {
            status: PrecompileStatus::Halt(reason),
            gas_used: 0,
            gas_refunded: 0,
            state_gas_used: 0,
            state_gas_spilled: 0,
            reservoir,
            bytes: Bytes::new(),
        }
    }

    /// Returns a new reverted precompile output.
    pub const fn revert(gas_used: u64, bytes: Bytes, reservoir: u64) -> Self {
        Self {
            status: PrecompileStatus::Revert,
            gas_used,
            gas_refunded: 0,
            state_gas_used: 0,
            state_gas_spilled: 0,
            reservoir,
            bytes,
        }
    }

    /// Returns `true` if the precompile execution was successful.
    pub const fn is_success(&self) -> bool {
        matches!(self.status, PrecompileStatus::Success)
    }

    /// Returns `true` if the precompile reverted.
    pub const fn is_revert(&self) -> bool {
        matches!(self.status, PrecompileStatus::Revert)
    }

    /// Returns `true` if the precompile halted.
    pub const fn is_halt(&self) -> bool {
        matches!(self.status, PrecompileStatus::Halt(_))
    }
}

/// Result of a native precompile execution.
pub type PrecompileResult = result::Result<PrecompileOutput, PrecompileError>;

/// Extension trait converting a base [`PrecompileResult`] into the engine result.
///
/// Applied at the single precompile-dispatch boundary (the `base_precompile!`
/// macro) where a native precompile hands its result back to the engine.
/// The engine-facing result (megarpc: identity; [`into_evm2`] converts for evm2).
pub trait IntoEnginePrecompileResult {
    fn into_engine(self) -> PrecompileResult;
}

impl IntoEnginePrecompileResult for PrecompileResult {
    fn into_engine(self) -> PrecompileResult {
        self
    }
}

/// megarpc: a native's result as evm2's precompile result, with its gas applied to the call's
/// tracker the way revm-handler 42's `precompile_output_to_interpreter_result` applies it to the
/// frame: a success or revert spends what the native used (more than the call had is an
/// out-of-gas halt), a success records its refund, a halt spends everything, and a fatal error
/// stops the block. The state gas the natives report is already in their regular gas (the
/// providers draw it from there) and EIP-8037's reservoir isn't in force, so neither is
/// applied apart.
pub fn into_evm2(
    result: PrecompileResult,
    gas: &mut evm2::interpreter::GasTracker,
) -> result::Result<evm2::evm::precompile::PrecompileOutput, evm2::precompiles::PrecompileError> {
    use evm2::precompiles::{PrecompileError as E, PrecompileHalt as H};
    let output = result.map_err(|PrecompileError::Fatal(msg)| E::Fatal(msg.into()))?;
    if let PrecompileStatus::Halt(PrecompileHalt::OutOfGas) = output.status {
        return Err(E::Halt(H::OutOfGas));
    }
    if gas.spend(output.gas_used).is_err() {
        return Err(E::Halt(H::OutOfGas));
    }
    match output.status {
        PrecompileStatus::Success => {
            gas.record_refund(output.gas_refunded);
            Ok(evm2::evm::precompile::PrecompileOutput::new(output.bytes))
        }
        PrecompileStatus::Revert => Err(E::Revert(output.bytes)),
        PrecompileStatus::Halt(_) => Err(E::Halt(H::OutOfGas)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revert_and_halt_constructors_set_status() {
        let revert = PrecompileOutput::revert(7, Bytes::new(), 3);
        assert!(revert.is_revert());
        assert_eq!(revert.gas_used, 7);

        let halt = PrecompileOutput::halt(PrecompileHalt::OutOfGas, 0);
        assert!(halt.is_halt());
    }

    #[test]
    fn default_account_info_has_empty_code_hash() {
        assert!(AccountInfo::default().is_empty_code_hash());
    }

    #[test]
    fn evm2_conversion_applies_gas_like_revm() {
        use evm2::interpreter::GasTracker;
        use evm2::precompiles::{PrecompileError as E, PrecompileHalt as H};

        let mut gas = GasTracker::new(1_000);
        let mut ok = PrecompileOutput::new(400, Bytes::from_static(&[1]), 0);
        ok.gas_refunded = 50;
        let out = into_evm2(Ok(ok), &mut gas).unwrap();
        assert_eq!(out.into_bytes(), Bytes::from_static(&[1]));
        assert_eq!(gas.remaining(), 600);
        assert_eq!(gas.refunded(), 50);

        let mut gas = GasTracker::new(1_000);
        let reverted = into_evm2(Ok(PrecompileOutput::revert(300, Bytes::from_static(&[2]), 0)), &mut gas);
        assert!(matches!(reverted, Err(E::Revert(b)) if b == Bytes::from_static(&[2])));
        assert_eq!(gas.remaining(), 700);

        let mut gas = GasTracker::new(100);
        let over = into_evm2(Ok(PrecompileOutput::new(101, Bytes::new(), 0)), &mut gas);
        assert!(matches!(over, Err(E::Halt(H::OutOfGas))));

        let mut gas = GasTracker::new(100);
        let halted = into_evm2(Ok(PrecompileOutput::halt(PrecompileHalt::OutOfGas, 0)), &mut gas);
        assert!(matches!(halted, Err(E::Halt(H::OutOfGas))));
    }
}
