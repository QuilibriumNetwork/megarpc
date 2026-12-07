//! Denim's BaseTime predeploy (base/base v1.5.6's `crates/common/evm/src/base_time.rs`, MIT): before
//! the activation block's transactions, its implementation's code goes in and the existing proxy at
//! `0x4200…0030` is linked to it (EIP-1967's implementation slot), so the block's metadata deposit
//! can set the time's milliseconds. The implementation slot marks the migration: once set, nothing
//! is rewritten. The proxy must be there, with code and the canonical proxy admin.
//!
//! The bytecodes are base/contracts commit `4848ec70`'s, as base/base ships them.

use alloy_primitives::{Address, B256, Bytes, U256, address, b256, hex, uint};
use evm2::bytecode::Bytecode;
use evm2::evm::PendingState;
use op_revm::OpEvm;

pub const BASE_TIME: Address = address!("0x4200000000000000000000000000000000000030");
pub const PROXY_ADMIN: Address = address!("0x4200000000000000000000000000000000000018");
pub const IMPLEMENTATION_ADDRESS: Address = address!("0xc0D3C0d3C0d3C0D3c0d3C0d3c0D3C0d3c0d30030");
pub const IMPLEMENTATION_CODE_HASH: B256 = b256!("0x9c4c8a497a69d0b8f2ba67be0bee7a1373186055978c3be6ec3068e0ec27f32a");
pub const PROXY_CODE_HASH: B256 = b256!("0xfa8c9db6c6cab7108dea276f4cd09d575674eb0852c0fa3187e59e98ef977998");
/// EIP-1967's implementation and admin slots.
pub const IMPLEMENTATION_SLOT: U256 = uint!(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc_U256);
pub const ADMIN_SLOT: U256 = uint!(0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103_U256);

/// The slot BaseTime keeps the block's milliseconds in, as a big-endian `u16` at byte 30.
pub const TIMESTAMP_MILLIS_PART_SLOT: U256 = U256::ZERO;
const TIMESTAMP_MILLIS_PART_OFFSET: usize = 30;

/// The milliseconds a [`TIMESTAMP_MILLIS_PART_SLOT`] value holds.
pub const fn decode_timestamp_millis_part(value: U256) -> u16 {
    let slot = value.to_be_bytes::<32>();
    u16::from_be_bytes([slot[TIMESTAMP_MILLIS_PART_OFFSET], slot[TIMESTAMP_MILLIS_PART_OFFSET + 1]])
}

pub fn implementation_bytecode() -> Bytes {
    hex::decode(include_str!("bytecode/base-time.hex").trim()).expect("hex").into()
}

pub fn proxy_bytecode() -> Bytes {
    hex::decode(include_str!("bytecode/proxy.hex").trim()).expect("hex").into()
}

#[derive(Debug, thiserror::Error)]
pub enum BaseTimeError {
    #[error("state: {0}")]
    Database(String),
    #[error("BaseTime activation requires the reserved proxy account")]
    MissingProxy,
    #[error("BaseTime activation requires existing proxy code")]
    CodelessProxy,
    #[error("BaseTime activation requires the canonical proxy admin, found {0:#x}")]
    UnexpectedProxyAdmin(U256),
}

/// The install, if Denim is active and the proxy isn't linked yet.
pub fn install(evm: &mut OpEvm<'_>, denim_active: bool) -> Result<Option<PendingState>, BaseTimeError> {
    if !denim_active {
        return Ok(None);
    }
    let db = |e: evm2::DatabaseError| BaseTimeError::Database(e.to_string());
    let state = evm.state_mut();
    let current = state.storage_slot_untracked(&BASE_TIME, &IMPLEMENTATION_SLOT).map_err(db)?;
    if !current.is_zero() {
        return Ok(None);
    }
    let proxy = state.account_info_untracked(&BASE_TIME).map_err(db)?.ok_or(BaseTimeError::MissingProxy)?;
    if proxy.code_hash == alloy_primitives::KECCAK256_EMPTY || proxy.code_hash == B256::ZERO {
        return Err(BaseTimeError::CodelessProxy);
    }
    let admin = state.storage_slot_untracked(&BASE_TIME, &ADMIN_SLOT).map_err(db)?;
    if admin != U256::from_be_slice(PROXY_ADMIN.as_slice()) {
        return Err(BaseTimeError::UnexpectedProxyAdmin(admin));
    }
    let before = state.account_info_untracked(&IMPLEMENTATION_ADDRESS).map_err(db)?;
    let after = before.clone().unwrap_or_default().with_code(Bytecode::new_raw(implementation_bytecode()));
    let mut pending = PendingState::default();
    pending.insert_account(IMPLEMENTATION_ADDRESS, before, Some(after));
    pending.insert_account(BASE_TIME, Some(proxy.clone()), Some(proxy));
    pending.insert_storage(BASE_TIME, IMPLEMENTATION_SLOT, current, U256::from_be_slice(IMPLEMENTATION_ADDRESS.as_slice()));
    Ok(Some(pending))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_artifacts_hash_to_their_code_hashes() {
        assert_eq!(alloy_primitives::keccak256(implementation_bytecode()), IMPLEMENTATION_CODE_HASH);
        assert_eq!(alloy_primitives::keccak256(proxy_bytecode()), PROXY_CODE_HASH);
    }
}
