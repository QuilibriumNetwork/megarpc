//! Monad's staking contract, native at 0x1000 (`category/execution/monad/staking` of monad
//! v0.16.7, GPL-3.0): validators and their delegators, rewards by accumulator, epochs and the
//! validator-set snapshots consensus reads. Users call it as a precompile (from FOUR); each
//! block's system transactions drive it (`syscall_reward`, `syscall_snapshot`,
//! `syscall_on_epoch_change`).
//!
//! Its state lives in the contract's storage exactly as the C++ lays it out ([`storage`]): packed
//! big-endian structs over consecutive slots from keys built of a namespace byte and ids.

pub mod contract;
pub mod storage;

use alloy_primitives::{Address, U256, address, uint};

use crate::chainspec::Revision;

/// The staking contract's address (`STAKING_CA`).
pub const STAKING_CA: Address = address!("0000000000000000000000000000000000001000");

/// Where priority fees would be distributed from (MIP-11, unscheduled).
pub const PRIORITY_FEE_DIST_ADDRESS: Address = address!("fee5fee5fee5fee5fee5fee5fee5fee5fee5fee5");

/// One MON, in wei.
pub const MON: U256 = uint!(1_000_000_000_000_000_000_U256);

/// The fixed-point bias of reward-per-token accumulators (1e36).
pub const UNIT_BIAS: U256 = uint!(1_000_000_000_000_000_000_000_000_000_000_000_000_U256);

/// The contract's limits (`staking/util/constants.hpp`).
pub mod limits {
    use super::*;

    pub const DUST_THRESHOLD: U256 = uint!(1_000_000_000_U256);
    pub const MAX_COMMISSION: U256 = MON;
    pub const MIN_AUTH_ADDRESS_STAKE: U256 = uint!(100_000_000_000_000_000_000_000_U256);
    pub const MIN_EXTERNAL_REWARD: U256 = DUST_THRESHOLD;
    pub const MAX_EXTERNAL_REWARD: U256 = uint!(10_000_000_000_000_000_000_000_000_U256);
    pub const ACTIVE_VALSET_SIZE: u64 = 200;
    pub const ARRAY_PAGINATION: u32 = 100;
    pub const WITHDRAWAL_DELAY: u64 = 1;

    /// The stake a validator needs to be active: 25M MON, 10M from FIVE.
    pub fn active_validator_stake(revision: Revision) -> U256 {
        let mon = if revision >= Revision::Five { 10_000_000u64 } else { 25_000_000 };
        U256::from(mon) * MON
    }

    /// Linked-list pages: 100, 50 from EIGHT.
    pub fn linked_list_pagination(revision: Revision) -> u32 {
        if revision >= Revision::Eight { 50 } else { 100 }
    }

    /// The largest block reward: 25 MON (18 with MIP-12, unscheduled).
    pub fn maximum_block_reward(_revision: Revision) -> U256 {
        U256::from(25u64) * MON
    }
}

/// The system calls' selectors.
pub mod selector {
    pub const REWARD: u32 = 0x791bdcf3;
    pub const SNAPSHOT: u32 = 0x157eeb21;
    pub const ON_EPOCH_CHANGE: u32 = 0x1d4e9f02;
}

/// Validator flags.
pub mod flags {
    pub const OK: u64 = 0;
    pub const STAKE_TOO_LOW: u64 = 1 << 0;
    pub const WITHDRAWN: u64 = 1 << 1;
    pub const DOUBLE_SIGN: u64 = 1 << 2;
}

/// Why a staking call failed (`StakingError`); a failed call reverts with the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakingError {
    InternalError,
    MethodNotSupported,
    InvalidInput,
    ValidatorExists,
    UnknownValidator,
    UnknownDelegator,
    WithdrawalIdExists,
    UnknownWithdrawalId,
    WithdrawalNotReady,
    InsufficientStake,
    InvalidSecpPubkey,
    InvalidBlsPubkey,
    InvalidSecpSignature,
    InvalidBlsSignature,
    SecpSignatureVerificationFailed,
    BlsSignatureVerificationFailed,
    NotInValidatorSet,
    SolvencyError,
    SnapshotInBoundary,
    InvalidEpochChange,
    RequiresAuthAddress,
    CommissionTooHigh,
    ValueNonZero,
    DelegationTooSmall,
    ExternalRewardTooSmall,
    ExternalRewardTooLarge,
}

impl StakingError {
    /// The message a failed call reverts with (`staking_error.cpp`).
    pub fn message(self) -> &'static str {
        use StakingError::*;
        match self {
            InternalError => "internal error",
            MethodNotSupported => "method not supported",
            InvalidInput => "invalid input",
            ValidatorExists => "validator exists",
            UnknownValidator => "unknown validator",
            UnknownDelegator => "unknown delegator",
            WithdrawalIdExists => "withdrawal id exists",
            UnknownWithdrawalId => "unknown withdrawal id",
            WithdrawalNotReady => "withdrawal not ready",
            InsufficientStake => "insufficient stake",
            InvalidSecpPubkey => "invalid secp pubkey",
            InvalidBlsPubkey => "invalid bls pubkey",
            InvalidSecpSignature => "invalid secp signature",
            InvalidBlsSignature => "invalid bls signature",
            SecpSignatureVerificationFailed => "secp signature verification failed",
            BlsSignatureVerificationFailed => "bls signature verification failed",
            NotInValidatorSet => "not in validator set",
            SolvencyError => "solvency error",
            SnapshotInBoundary => "snapshot in boundary",
            InvalidEpochChange => "invalid epoch change",
            RequiresAuthAddress => "requires auth address",
            CommissionTooHigh => "commission too high",
            ValueNonZero => "value is nonzero",
            DelegationTooSmall => "delegation is too small",
            ExternalRewardTooSmall => "external reward too small",
            ExternalRewardTooLarge => "external reward too large",
        }
    }
}

impl std::fmt::Display for StakingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants() {
        assert_eq!(UNIT_BIAS, U256::from(10u64).pow(U256::from(36u64)));
        assert_eq!(limits::MIN_AUTH_ADDRESS_STAKE, U256::from(100_000u64) * MON);
        assert_eq!(limits::MAX_EXTERNAL_REWARD, U256::from(10u64).pow(U256::from(25u64)));
    }
}
