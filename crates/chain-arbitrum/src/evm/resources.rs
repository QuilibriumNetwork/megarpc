//! The per-resource gas ([`crate::multigas`]) of the opcodes whose gas isn't all computation, as
//! the Arbitrum geth fork's gas functions attribute it (`core/vm/gas_table.go`,
//! `operations_acl.go`, `instructions.go`, `evm.go`; LGPL-3.0, the fork at `0e446032`). Each
//! wraps evm2's instruction and records what the fork records, while the transaction is recorded
//! (ArbOS 60 on); the rest of an opcode's gas is its frame's computation.
//!
//! The fork's order of charges differs from evm2's in two ways the record shows: it charges a
//! call's cold-account surcharge (and an EIP-7702 delegate's) before the rest of its gas, and
//! takes them back when the rest can't be paid; and it charges a value-bearing CALL, an SSTORE, a
//! LOG and a SELFDESTRUCT before refusing them in a static frame (evm2 refuses first). The frame
//! halts either way; the wrappers record what the fork had kept.

#![allow(unsafe_code)]

use alloy_primitives::{Address, B256, U256};
use evm2::EvmFeatures;
use evm2::interpreter::instructions as instr;
use evm2::interpreter::private::{Instruction, InstructionFlags, split_gas_state};
use evm2::interpreter::{Gas, InterpreterState, MessageKind, Pc, Result, StackMut, Word};

use super::ArbEvmTypes;
use crate::multigas::{HISTORY_GROWTH, STORAGE_ACCESS_READ, STORAGE_ACCESS_WRITE, STORAGE_GROWTH};

type State<'f, 'h> = InterpreterState<'f, 'h, ArbEvmTypes>;

/// EIP-2929's cold surcharge on an account access (the warm 100 being the opcode's static gas).
const COLD_ACCOUNT_SURCHARGE: u64 = 2_500;
const COLD_ACCOUNT: u64 = 2_600;
const WARM_READ: u64 = 100;
const COLD_SLOAD_SURCHARGE: u64 = 2_000;
const COLD_SLOAD: u64 = 2_100;
const NEW_ACCOUNT: u64 = 25_000;
const VALUE_TRANSFER: u64 = 9_000;
const SSTORE_SET: u64 = 20_000;
/// SSTORE's reset cost less the cold surcharge (5,000 − 2,100).
const SSTORE_RESET: u64 = 2_900;
const SSTORE_SENTRY: u64 = 2_300;
const LOG_TOPIC: u64 = 375;
/// The part of a topic's cost that is history (32 bytes at a log byte's 8 gas).
const LOG_TOPIC_HISTORY: u64 = 256;
const LOG_DATA: u64 = 8;
const COPY_WORD: u64 = 3;
const CREATE_DATA: u64 = 200;
/// SELFDESTRUCT's static 5,000 less the warm read the fork counts as computation.
const SELFDESTRUCT_WRITE: u64 = 4_900;
/// The largest memory size the fork prices (`memoryGasCost`).
const MAX_PRICED_MEMORY: u64 = 0x1F_FFFF_FFE0;

fn on(state: &mut State<'_, '_>) -> bool {
    state.host().ext().multigas.is_on()
}

fn record(state: &mut State<'_, '_>, kind: usize, amount: u64) {
    if amount != 0 {
        state.host().ext_mut().multigas.record(kind, amount);
    }
}

fn address_of(word: Word) -> Address {
    Address::from_word(B256::from(word))
}

fn warm(state: &mut State<'_, '_>, address: &Address) -> bool {
    state.host().state().is_account_warm(address)
}

/// `StateDB.Empty`: no account, or no nonce, balance or code.
fn empty(state: &mut State<'_, '_>, address: &Address) -> Result<bool> {
    let info = state.host().state_mut().account_info_untracked(address).map_err(|e| state.fail(e))?;
    Ok(info.is_none_or(|info| info.is_empty()))
}

/// `calcMemSize64`: the memory an operation's range needs, `None` past 64 bits.
fn mem_size(offset: Word, len: Word) -> Option<u64> {
    let len = u64::try_from(len).ok()?;
    if len == 0 {
        return Some(0);
    }
    u64::try_from(offset).ok()?.checked_add(len)
}

/// The fork's memory charge for growing to `size` bytes (`memoryGasCost`): `None` when it refuses
/// the size.
fn expansion(state: &mut State<'_, '_>, size: u64) -> Option<u64> {
    if size > MAX_PRICED_MEMORY {
        return None;
    }
    let cost = |words: u64| 3 * words + words * words / 512;
    let (new, old) = (size.div_ceil(32), state.memory().len() as u64 / 32);
    Some(if new > old { cost(new) - cost(old) } else { 0 })
}

/// Wraps evm2's `$inner`, whose stack holds an account at `$depth`: a cold access is a storage read
/// of the surcharge (BALANCE, EXTCODESIZE, EXTCODEHASH).
macro_rules! account_read {
    ($name:ident, $inner:ty) => {
        pub struct $name;

        impl Instruction<ArbEvmTypes> for $name {
            const FLAGS: InstructionFlags = <$inner as Instruction<ArbEvmTypes>>::FLAGS;

            fn execute(pc: &mut Pc, stack: StackMut<'_>, state: &mut State<'_, '_>) -> Result {
                let cold = on(state) && stack.peek(0).is_some_and(|word| !warm(state, &address_of(word)));
                <$inner as Instruction<ArbEvmTypes>>::execute(pc, stack, state)?;
                if cold {
                    record(state, STORAGE_ACCESS_READ, COLD_ACCOUNT_SURCHARGE);
                }
                Ok(())
            }
        }
    };
}

account_read!(ArbBalance, instr::balance<ArbEvmTypes>);
account_read!(ArbExtcodesize, instr::extcodesize<ArbEvmTypes>);
account_read!(ArbExtcodehash, instr::extcodehash<ArbEvmTypes>);

/// EXTCODECOPY: the cold surcharge and the copied words are storage reads.
pub struct ArbExtcodecopy;

impl Instruction<ArbEvmTypes> for ArbExtcodecopy {
    const FLAGS: InstructionFlags = <instr::extcodecopy<ArbEvmTypes> as Instruction<ArbEvmTypes>>::FLAGS;

    fn execute(pc: &mut Pc, stack: StackMut<'_>, state: &mut State<'_, '_>) -> Result {
        let parts = match (on(state), stack.peekn::<4>()) {
            (true, Some([address, _, _, len])) => {
                let words = u64::try_from(len).unwrap_or(u64::MAX).div_ceil(32);
                let cold = !warm(state, &address_of(address));
                Some(words.saturating_mul(COPY_WORD) + if cold { COLD_ACCOUNT_SURCHARGE } else { 0 })
            }
            _ => None,
        };
        <instr::extcodecopy<ArbEvmTypes> as Instruction<ArbEvmTypes>>::execute(pc, stack, state)?;
        if let Some(read) = parts {
            record(state, STORAGE_ACCESS_READ, read);
        }
        Ok(())
    }
}

/// SLOAD: a cold slot's surcharge is a storage read.
pub struct ArbSload;

impl Instruction<ArbEvmTypes> for ArbSload {
    const FLAGS: InstructionFlags = <instr::sload<ArbEvmTypes> as Instruction<ArbEvmTypes>>::FLAGS;

    fn execute(pc: &mut Pc, stack: StackMut<'_>, state: &mut State<'_, '_>) -> Result {
        let cold = on(state) && {
            let address = state.message().destination;
            stack.peek(0).is_some_and(|key| !state.host().state().is_storage_warm(&address, &key))
        };
        <instr::sload<ArbEvmTypes> as Instruction<ArbEvmTypes>>::execute(pc, stack, state)?;
        if cold {
            record(state, STORAGE_ACCESS_READ, COLD_SLOAD_SURCHARGE);
        }
        Ok(())
    }
}

/// SSTORE's charges (`makeGasSStoreFunc`): the cold surcharge a storage read; a new slot storage
/// growth, an existing clean slot's write a storage write, and the rest (a no-op, a dirty slot)
/// computation. Returns the storage read, the kind and amount of the rest, and their total.
fn sstore_parts(cold: bool, original: U256, present: U256, new: U256) -> (u64, Option<(usize, u64)>, u64) {
    let read = if cold { COLD_SLOAD } else { 0 };
    let (rest, cost) = if present == new || original != present {
        (None, WARM_READ)
    } else if original.is_zero() {
        (Some((STORAGE_GROWTH, SSTORE_SET)), SSTORE_SET)
    } else {
        (Some((STORAGE_ACCESS_WRITE, SSTORE_RESET)), SSTORE_RESET)
    };
    (read, rest, read + cost)
}

fn record_sstore(state: &mut State<'_, '_>, (read, rest, _): (u64, Option<(usize, u64)>, u64)) {
    record(state, STORAGE_ACCESS_READ, read);
    if let Some((kind, amount)) = rest {
        record(state, kind, amount);
    }
}

pub struct ArbSstore;

impl Instruction<ArbEvmTypes> for ArbSstore {
    const FLAGS: InstructionFlags = <instr::sstore<ArbEvmTypes> as Instruction<ArbEvmTypes>>::FLAGS;

    fn execute(pc: &mut Pc, stack: StackMut<'_>, state: &mut State<'_, '_>) -> Result {
        if !on(state) {
            return <instr::sstore<ArbEvmTypes> as Instruction<ArbEvmTypes>>::execute(pc, stack, state);
        }
        let Some([key, value]) = stack.peekn::<2>() else {
            return <instr::sstore<ArbEvmTypes> as Instruction<ArbEvmTypes>>::execute(pc, stack, state);
        };
        let address = state.message().destination;
        let cold = !state.host().state().is_storage_warm(&address, &key);
        let present = state.host().state_mut().storage_slot_untracked(&address, &key).map_err(|e| state.fail(e))?;
        let original = state.host().state_mut().read_committed_storage(&address, &key).map_err(|e| state.fail(e))?;
        let parts = sstore_parts(cold, original, present, value);
        // SAFETY: the gas is only read here.
        let left = unsafe { split_gas_state(state) }.0.remaining();
        if state.is_static() {
            // The fork charges before refusing the write.
            if left > SSTORE_SENTRY && left >= parts.2 {
                record_sstore(state, parts);
            }
            return <instr::sstore<ArbEvmTypes> as Instruction<ArbEvmTypes>>::execute(pc, stack, state);
        }
        <instr::sstore<ArbEvmTypes> as Instruction<ArbEvmTypes>>::execute(pc, stack, state)?;
        record_sstore(state, parts);
        Ok(())
    }
}

/// LOG0–LOG4: each topic's 32 bytes and the data are history growth (`makeGasLog`).
pub struct ArbLog<const N: usize>;

impl<const N: usize> Instruction<ArbEvmTypes> for ArbLog<N> {
    const FLAGS: InstructionFlags = <instr::log<ArbEvmTypes, N> as Instruction<ArbEvmTypes>>::FLAGS;

    fn execute(pc: &mut Pc, stack: StackMut<'_>, state: &mut State<'_, '_>) -> Result {
        let Some([offset, len]) = stack.peekn::<2>().filter(|_| on(state)) else {
            return <instr::log<ArbEvmTypes, N> as Instruction<ArbEvmTypes>>::execute(pc, stack, state);
        };
        let n = N as u64;
        let bytes = u64::try_from(len).unwrap_or(u64::MAX);
        let history = (n * LOG_TOPIC_HISTORY).saturating_add(bytes.saturating_mul(LOG_DATA));
        if state.is_static() {
            // The fork charges before refusing the log.
            // SAFETY: the gas is only read here.
            let left = unsafe { split_gas_state(state) }.0.remaining();
            let cost = mem_size(offset, len)
                .and_then(|size| expansion(state, size))
                .map(|memory| memory.saturating_add(n * LOG_TOPIC).saturating_add(bytes.saturating_mul(LOG_DATA)));
            if cost.is_some_and(|cost| left >= cost) {
                record(state, HISTORY_GROWTH, history);
            }
            return <instr::log<ArbEvmTypes, N> as Instruction<ArbEvmTypes>>::execute(pc, stack, state);
        }
        <instr::log<ArbEvmTypes, N> as Instruction<ArbEvmTypes>>::execute(pc, stack, state)?;
        record(state, HISTORY_GROWTH, history);
        Ok(())
    }
}

/// SELFDESTRUCT's charges (the fork's `makeSelfdestructGasFn`), recorded before evm2's (or
/// ArbOS's Stylus) instruction runs: the static 5,000 is a warm read's computation and the rest a
/// storage write; then, when the frame can pay them, a cold beneficiary's 2,600 a storage read and
/// a new account's 25,000 storage growth.
pub fn selfdestruct_parts(state: &mut State<'_, '_>, stack: &StackMut<'_>) -> Result {
    if !on(state) {
        return Ok(());
    }
    record(state, STORAGE_ACCESS_WRITE, SELFDESTRUCT_WRITE);
    let Some(target) = stack.peek(0).map(address_of) else { return Ok(()) };
    let cold = !warm(state, &target);
    let acting = state.message().destination;
    let balance = state.host().state_mut().account_info_untracked(&acting).map_err(|e| state.fail(e))?;
    let new = balance.is_some_and(|info| !info.balance.is_zero()) && empty(state, &target)?;
    let (read, growth) = (if cold { COLD_ACCOUNT } else { 0 }, if new { NEW_ACCOUNT } else { 0 });
    // SAFETY: the gas is only read here.
    let left = unsafe { split_gas_state(state) }.0.remaining();
    if left >= read + growth {
        record(state, STORAGE_ACCESS_READ, read);
        record(state, STORAGE_GROWTH, growth);
    }
    Ok(())
}

/// The gas a returning child used: its limit less what it gave back to its parent.
pub(crate) fn child_used(gas_limit: u64, result: &evm2::interpreter::MessageResult<ArbEvmTypes>) -> u64 {
    let returned = if result.stop.is_success() || result.stop.is_frame_revert() { result.gas.remaining() } else { 0 };
    gas_limit.saturating_sub(returned)
}

/// A call's charges (`makeCallVariantGasCallEIP7702` and the call opcodes), from the state before
/// it: the target's cold surcharge and an EIP-7702 delegate's resolution are storage reads, a
/// CALL's value to an empty account storage growth.
struct CallParts {
    cold: bool,
    delegate: Option<u64>,
    transfers: bool,
    new_account: bool,
    /// The memory the call's ranges need (`None` past 64 bits).
    memory: Option<u64>,
}

impl CallParts {
    fn of(state: &mut State<'_, '_>, stack: &StackMut<'_>, kind: MessageKind) -> Result<Option<Self>> {
        let with_value = matches!(kind, MessageKind::Call | MessageKind::CallCode);
        let words: Option<[Word; 7]> = if with_value {
            stack.peekn::<7>()
        } else {
            stack.peekn::<6>().map(|[g, to, a, b, c, d]| [g, to, U256::ZERO, a, b, c, d])
        };
        let Some([_, to, value, in_offset, in_len, out_offset, out_len]) = words else { return Ok(None) };
        let to = address_of(to);
        let cold = !warm(state, &to);
        let delegate = if state.feature(EvmFeatures::EIP7702) {
            let code = state.host().state_mut().code_untracked(&to).map_err(|e| state.fail(e))?;
            code.eip7702_address().map(|target| if warm(state, &target) { WARM_READ } else { COLD_ACCOUNT })
        } else {
            None
        };
        let transfers = !value.is_zero();
        let new_account = kind == MessageKind::Call && transfers && empty(state, &to)?;
        let memory = match (mem_size(in_offset, in_len), mem_size(out_offset, out_len)) {
            (Some(a), Some(b)) => a.max(b).checked_next_multiple_of(32),
            _ => None,
        };
        Ok(Some(Self { cold, delegate, transfers, new_account, memory }))
    }

    /// What the fork records when the call ran.
    fn record(&self, state: &mut State<'_, '_>) {
        let cold = if self.cold { COLD_ACCOUNT_SURCHARGE } else { 0 };
        record(state, STORAGE_ACCESS_READ, cold + self.delegate.unwrap_or(0));
        if self.new_account {
            record(state, STORAGE_GROWTH, NEW_ACCOUNT);
        }
    }

    /// What the fork kept of its charges when evm2 refused the call with `left` gas: the cold
    /// surcharge when the memory size or the delegate's resolution then failed; and everything when
    /// a static frame's value-bearing CALL could pay (the fork refuses it only after charging).
    fn record_refused(&self, state: &mut State<'_, '_>, kind: MessageKind, mut left: u64) {
        let Some(size) = self.memory else { return };
        let mut read = 0;
        if self.cold {
            if left < COLD_ACCOUNT_SURCHARGE {
                return;
            }
            left -= COLD_ACCOUNT_SURCHARGE;
            read = COLD_ACCOUNT_SURCHARGE;
        }
        let Some(memory) = expansion(state, size) else {
            record(state, STORAGE_ACCESS_READ, read);
            return;
        };
        if let Some(delegate) = self.delegate {
            if left < delegate {
                record(state, STORAGE_ACCESS_READ, read);
                return;
            }
            left -= delegate;
            read += delegate;
        }
        let rest = memory
            + if self.transfers && kind != MessageKind::DelegateCall && kind != MessageKind::StaticCall {
                VALUE_TRANSFER
            } else {
                0
            }
            + if self.new_account { NEW_ACCOUNT } else { 0 };
        if kind == MessageKind::Call && self.transfers && state.is_static() && left >= rest {
            record(state, STORAGE_ACCESS_READ, read);
            if self.new_account {
                record(state, STORAGE_GROWTH, NEW_ACCOUNT);
            }
        }
    }
}

fn call(stack: StackMut<'_>, gas: &mut Gas, state: &mut State<'_, '_>, kind: MessageKind) -> Result {
    if !on(state) {
        return instr::call_with(stack, gas, state, kind, |_, _, _| Ok(()), |_, _, _, _| Ok(()));
    }
    let parts = CallParts::of(state, &stack, kind)?;
    let left = gas.remaining();
    let mut ran = false;
    let result = instr::call_with(
        stack,
        gas,
        state,
        kind,
        |_, state, _| {
            ran = true;
            state.host().ext_mut().multigas.enter();
            Ok(())
        },
        |_, state, message, result| {
            state.host().ext_mut().multigas.leave(child_used(message.gas_limit, result));
            Ok(())
        },
    );
    if let Some(parts) = parts {
        if ran { parts.record(state) } else { parts.record_refused(state, kind, left) }
    }
    result
}

macro_rules! call_op {
    ($name:ident, $inner:ty, $kind:expr) => {
        pub struct $name;

        impl Instruction<ArbEvmTypes> for $name {
            const FLAGS: InstructionFlags = <$inner as Instruction<ArbEvmTypes>>::FLAGS;

            fn execute(_pc: &mut Pc, stack: StackMut<'_>, state: &mut State<'_, '_>) -> Result {
                // SAFETY: evm2's call opcodes take the gas and the state apart in the same way.
                let (gas, state) = unsafe { split_gas_state(state) };
                call(stack, gas, state, $kind)
            }
        }
    };
}

call_op!(ArbCall, instr::call<ArbEvmTypes>, MessageKind::Call);
call_op!(ArbCallcode, instr::callcode<ArbEvmTypes>, MessageKind::CallCode);
call_op!(ArbDelegatecall, instr::delegatecall<ArbEvmTypes>, MessageKind::DelegateCall);
call_op!(ArbStaticcall, instr::staticcall<ArbEvmTypes>, MessageKind::StaticCall);

/// CREATE and CREATE2: the child's record, with its deployed code's 200 gas a byte as storage
/// growth (`initNewContract`).
pub struct ArbCreate<const IS_CREATE2: bool>;

impl<const IS_CREATE2: bool> Instruction<ArbEvmTypes> for ArbCreate<IS_CREATE2> {
    const FLAGS: InstructionFlags = <instr::create<ArbEvmTypes, IS_CREATE2> as Instruction<ArbEvmTypes>>::FLAGS;

    fn execute(_pc: &mut Pc, stack: StackMut<'_>, state: &mut State<'_, '_>) -> Result {
        // SAFETY: evm2's create opcode takes the gas and the state apart in the same way.
        let (gas, state) = unsafe { split_gas_state(state) };
        if !on(state) {
            return instr::create_with(stack, gas, state, IS_CREATE2, |_, _, _| Ok(()), |_, _, _, _| Ok(()));
        }
        instr::create_with(
            stack,
            gas,
            state,
            IS_CREATE2,
            |_, state, _| {
                state.host().ext_mut().multigas.enter();
                Ok(())
            },
            |_, state, message, result| {
                leave_create(state, message.gas_limit, result)?;
                Ok(())
            },
        )
    }
}

/// Ends a creation's frame: its deployed code's charge, then its record.
fn leave_create(
    state: &mut State<'_, '_>,
    gas_limit: u64,
    result: &evm2::interpreter::MessageResult<ArbEvmTypes>,
) -> Result {
    if result.stop.is_success()
        && let Some(address) = result.created_address
    {
        let code = state.host().state_mut().code_untracked(&address).map_err(|e| state.fail(e))?;
        record(state, STORAGE_GROWTH, (code.original_byte_slice().len() as u64).saturating_mul(CREATE_DATA));
    }
    state.host().ext_mut().multigas.leave(child_used(gas_limit, result));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sstore_parts_follow_the_forks_cases() {
        let (z, a, b) = (U256::ZERO, U256::from(1), U256::from(2));
        // A new slot, cold: 2,100 read and 20,000 growth.
        assert_eq!(sstore_parts(true, z, z, a), (2_100, Some((STORAGE_GROWTH, 20_000)), 22_100));
        // An existing clean slot: 2,900 write.
        assert_eq!(sstore_parts(false, a, a, b), (0, Some((STORAGE_ACCESS_WRITE, 2_900)), 2_900));
        // A no-op and a dirty slot: computation.
        assert_eq!(sstore_parts(false, a, a, a), (0, None, 100));
        assert_eq!(sstore_parts(true, a, b, z), (2_100, None, 2_200));
    }

    #[test]
    fn memory_sizes_are_calc_mem_size_64() {
        assert_eq!(mem_size(U256::from(u64::MAX), U256::ZERO), Some(0));
        assert_eq!(mem_size(U256::from(10), U256::from(5)), Some(15));
        assert_eq!(mem_size(U256::from(u64::MAX), U256::from(1)), None);
        assert_eq!(mem_size(U256::MAX, U256::from(1)), None);
    }
}
