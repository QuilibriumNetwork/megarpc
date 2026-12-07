//! BVM_ETH, ETH on Mantle (mantle-xyz/revm v107-mantle-arsia.2's `op-revm/src/transaction/bvm_eth.rs`,
//! MIT): an ERC-20 at `0xdEAd…1111` whose balances (slot `keccak(owner, 0)`) and total supply
//! (slot 2) a deposit writes directly, before the deposit runs.
//!
//! A deposit's `eth_value` is minted to its sender (a `Mint(address indexed, uint256)` log; no
//! `Transfer`), and its `eth_tx_value` moved from the sender to its target (a creation's address for
//! a creation; nothing when the target is the sender), with a `Transfer` log; zero means none. Too
//! little BVM_ETH for the move fails the deposit before it runs. Afterwards BVM_ETH and the slots
//! written are cold, as op-geth's direct state writes leave them.
//!
//! Before the BVM_ETH mint upgrade (Mantle Sepolia's blocks before 2024-07-10; Mantle's op-geth
//! v1.6.4 `mintBVMETH`, LGPL, ported) the `eth_value` is minted to the target instead, and nothing
//! is moved.

use alloy_primitives::{Address, B256, Bytes, Log, LogData, U256, address, b256, keccak256};
use op_revm::{MantleDeposit, OpEvm};

pub const BVM_ETH: Address = address!("0xdEAddEaDdeadDEadDEADDEAddEADDEAddead1111");
/// `keccak("Mint(address,uint256)")`.
pub const MINT_TOPIC: B256 = b256!("0x0f6798a560793a54c3bcfe86a93cde1e73087d944c0ea20544137d4121396885");
/// `keccak("Transfer(address,address,uint256)")`.
pub const TRANSFER_TOPIC: B256 = b256!("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
/// The total supply's slot.
pub const TOTAL_SUPPLY_SLOT: U256 = U256::from_limbs([2, 0, 0, 0]);

/// `owner`'s balance slot: `keccak(abi.encode(owner, 0))`.
pub fn balance_slot(owner: Address) -> U256 {
    let mut preimage = [0u8; 64];
    preimage[12..32].copy_from_slice(owner.as_slice());
    U256::from_be_bytes(keccak256(preimage).0)
}

/// Why a deposit's BVM_ETH move failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BvmEthError {
    #[error("insufficient BVM_ETH for the deposit's transfer")]
    InsufficientFunds,
    #[error("state: {0}")]
    Database(String),
}

fn db(e: evm2::DatabaseError) -> BvmEthError {
    BvmEthError::Database(e.to_string())
}

fn slot(host: &mut OpEvm<'_>, key: U256) -> Result<U256, BvmEthError> {
    Ok(host.state_mut().storage_slot(&BVM_ETH, key).map_err(db)?.current())
}

fn set(host: &mut OpEvm<'_>, key: U256, value: U256, written: &mut Vec<U256>) -> Result<(), BvmEthError> {
    host.state_mut().storage_slot(&BVM_ETH, key).map_err(db)?.set(value);
    if !written.contains(&key) {
        written.push(key);
    }
    Ok(())
}

fn log(host: &mut OpEvm<'_>, topics: Vec<B256>, value: U256) {
    let data = LogData::new(topics, Bytes::from(value.to_be_bytes_vec())).expect("at most four topics");
    host.log(Log { address: BVM_ETH, data });
}

/// The deposit's target: its `to`, or for a creation the address `caller` creates at its nonce
/// (before the deposit bumps it).
fn target(host: &mut OpEvm<'_>, deposit: &MantleDeposit, caller: Address) -> Result<Address, BvmEthError> {
    Ok(match deposit.deposit.to {
        alloy_primitives::TxKind::Call(to) => to,
        alloy_primitives::TxKind::Create => {
            let nonce = host.state_mut().account(&caller).map_err(db)?.nonce();
            caller.create(nonce)
        }
    })
}

/// The deposit's BVM_ETH changes (the mint, and unless `mint_only` the move), for `caller`, before
/// its nonce is bumped.
pub fn process_eth_deposit(
    host: &mut OpEvm<'_>,
    deposit: &MantleDeposit,
    caller: Address,
    mint_only: bool,
) -> Result<(), BvmEthError> {
    let upgraded = crate::evm::mantle_state(host).is_none_or(|state| state.bvm_eth_mint_upgrade);
    let eth_value = Some(deposit.eth_value).filter(|v| !v.is_zero());
    let eth_tx_value = deposit.eth_tx_value.filter(|v| !v.is_zero() && upgraded);
    if eth_value.is_none() && (mint_only || eth_tx_value.is_none()) {
        return Ok(());
    }
    host.state_mut().account(&BVM_ETH).map_err(db)?;
    let mut written = Vec::new();
    if let Some(value) = eth_value {
        let recipient = if upgraded { caller } else { target(host, deposit, caller)? };
        let key = balance_slot(recipient);
        let balance = slot(host, key)?.saturating_add(value);
        set(host, key, balance, &mut written)?;
        let supply = slot(host, TOTAL_SUPPLY_SLOT)?.saturating_add(value);
        set(host, TOTAL_SUPPLY_SLOT, supply, &mut written)?;
        log(host, vec![MINT_TOPIC, recipient.into_word()], value);
    }
    if let (Some(value), false) = (eth_tx_value, mint_only) {
        let to = target(host, deposit, caller)?;
        if to != caller {
            let (from_key, to_key) = (balance_slot(caller), balance_slot(to));
            let from_balance = slot(host, from_key)?;
            let to_balance = slot(host, to_key)?;
            if from_balance < value {
                return Err(BvmEthError::InsufficientFunds);
            }
            set(host, from_key, from_balance - value, &mut written)?;
            set(host, to_key, to_balance.saturating_add(value), &mut written)?;
            log(host, vec![TRANSFER_TOPIC, caller.into_word(), to.into_word()], value);
        }
    }
    // (op-geth's writes never touch the access list)
    let state = host.state_mut();
    state.set_account_warm(&BVM_ETH, false);
    for key in written {
        state.set_storage_warm(&BVM_ETH, key, false);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balance_slots_are_solidity_mapping_slots() {
        // keccak(abi.encode(address(0), 0))
        assert_eq!(
            balance_slot(Address::ZERO),
            U256::from_be_bytes(b256!("0xad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5").0)
        );
    }
}
