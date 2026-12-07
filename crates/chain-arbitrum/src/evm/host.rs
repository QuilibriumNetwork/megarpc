//! ArbOS's host on evm2's journaled state: its storage is the ArbOS account's, balances are
//! accounts', and events are the EVM's logs (so a reverted call drops them all).
//!
//! Balances move as geth's `StateDB` moves them, down to one of its quirks that reaches the
//! state root. `SubBalance(0)` neither changes nor touches an account, but does create its state
//! object. An account deleted earlier in the block (EIP-161, at a transaction's end) is still in
//! the `StateDB`'s pending set, so the object made for it then is written at the block's end
//! as an empty account. Retryables hit this: a submission escrowing no value leaves its escrow
//! empty (deleted), and the auto-redeem in the same block debits the escrow by zero, so the
//! escrow exists, empty, from then on (Arbitrum One, block 22,209,702).
//!
//! From ArbOS 30 (the transaction's version, which is the block context's), every ArbOS debit
//! touches the account it debits, zero ones included, as a zero credit would: such an escrow is
//! deleted again (Arbitrum One, block 249,719,158), and an empty account that a zero debit is the
//! only thing to touch goes.

use alloy_primitives::{Address, B256, Bytes, Log, U256};

use super::ArbEvmTypes;
use crate::arbos::{ARBOS_STATE, ArbError, Host, Move, Res};

fn is_empty(account: &evm2::evm::AccountInfo) -> bool {
    account.balance.is_zero() && account.nonce == 0 && account.code_hash == alloy_primitives::KECCAK256_EMPTY
}

fn state_error(e: impl std::fmt::Display) -> ArbError {
    ArbError::Database(e.to_string())
}

impl Host for evm2::Evm<'_, ArbEvmTypes> {
    fn sload(&mut self, slot: B256) -> Res<B256> {
        let key = U256::from_be_bytes(slot.0);
        self.state_mut().storage_slot_untracked(&ARBOS_STATE, &key).map(B256::from).map_err(state_error)
    }

    fn sstore(&mut self, slot: B256, value: B256) -> Res<()> {
        let key = U256::from_be_bytes(slot.0);
        self.state_mut()
            .storage(&ARBOS_STATE)
            .and_then(|s| s.into_slot(key))
            .map(|mut slot| slot.set(U256::from_be_bytes(value.0)))
            .map_err(state_error)
    }

    fn balance(&mut self, address: Address) -> Res<U256> {
        self.state_mut().account(&address).map(|a| a.balance()).map_err(state_error)
    }

    fn add_balance(&mut self, address: Address, amount: U256) -> Res<()> {
        let empty = {
            let mut account = self.state_mut().account(&address).map_err(state_error)?;
            account.add_balance(amount);
            account.get().is_none_or(is_empty)
        };
        if empty {
            self.ext_mut().left_empty.push(address);
        }
        Ok(())
    }

    fn sub_balance(&mut self, address: Address, amount: U256) -> Res<()> {
        let deleted_earlier = self.ext().deleted_in_block.contains(&address);
        let arbos = self.ext().arbos_version;
        let empty = {
            let mut account = self.state_mut().account(&address).map_err(state_error)?;
            if amount.is_zero() {
                if arbos >= 30 {
                    drop(account);
                    return self.add_balance(address, U256::ZERO);
                }
                // `SubBalance(0)`: no change and no touch, but an account deleted earlier in the
                // block comes back, empty (the module's note).
                if account.get().is_none() && deleted_earlier {
                    account.override_balance(U256::ZERO);
                }
                return Ok(());
            }
            let balance = account.balance();
            if balance < amount {
                return Err(ArbError::InsufficientBalance(format!("{address} has {balance}, wants {amount}")));
            }
            account.set_balance(balance - amount);
            account.get().is_none_or(is_empty)
        };
        if empty {
            self.ext_mut().left_empty.push(address);
        }
        Ok(())
    }

    fn emit(&mut self, address: Address, topics: Vec<B256>, data: Bytes) {
        self.log(Log::new_unchecked(address, topics, data));
    }

    fn l2_block_hash(&mut self, number: u64) -> Res<B256> {
        evm2::interpreter::Host::block_hash(self, &U256::from(number)).map_err(state_error)
    }

    fn record_moves(&mut self, moves: Vec<Move>) {
        self.ext_mut().moves.extend(moves);
    }

    fn code_hash(&mut self, address: Address) -> Res<B256> {
        let account = self.state_mut().account(&address).map_err(state_error)?;
        Ok(account.get().map_or(B256::ZERO, |a| a.code_hash))
    }

    fn multigas(&mut self, kind: usize, amount: u64) {
        self.ext_mut().multigas.record(kind, amount);
    }

    fn multigas_clear(&mut self) {
        self.ext_mut().multigas.clear_frame();
    }

    fn stylus_open_pages(&mut self) -> u16 {
        self.ext().stylus_open_pages
    }

    fn is_warm(&mut self, address: Address) -> Res<bool> {
        Ok(self.state_mut().account(&address).map_err(state_error)?.is_warm())
    }

    fn warm(&mut self, address: Address) -> Res<()> {
        self.state_mut().account(&address).map_err(state_error)?.warm();
        Ok(())
    }

    fn self_destructed(&mut self, address: Address) -> Res<bool> {
        Ok(self.state_mut().account(&address).map_err(state_error)?.is_destructed())
    }

    fn set_code(&mut self, address: Address, code: Bytes) -> Res<()> {
        self.state_mut()
            .account(&address)
            .map(|mut account| account.set_code_slow(evm2::bytecode::Bytecode::new_raw(code)))
            .map_err(state_error)
    }

    fn account_sload(&mut self, address: Address, slot: B256) -> Res<B256> {
        let key = U256::from_be_bytes(slot.0);
        self.state_mut().storage_slot_untracked(&address, &key).map(B256::from).map_err(state_error)
    }

    fn account_sstore(&mut self, address: Address, slot: B256, value: B256) -> Res<()> {
        let key = U256::from_be_bytes(slot.0);
        self.state_mut()
            .storage(&address)
            .and_then(|s| s.into_slot(key))
            .map(|mut slot| slot.set(U256::from_be_bytes(value.0)))
            .map_err(state_error)
    }

    fn nonce(&mut self, address: Address) -> Res<u64> {
        self.state_mut().account(&address).map(|account| account.nonce()).map_err(state_error)
    }

    fn set_nonce(&mut self, address: Address, nonce: u64) -> Res<()> {
        self.state_mut().account(&address).map(|mut account| account.set_nonce(nonce)).map_err(state_error)
    }

    fn code(&mut self, address: Address) -> Res<Bytes> {
        self.state_mut().code_untracked(&address).map(|code| code.original_bytes()).map_err(state_error)
    }
}
