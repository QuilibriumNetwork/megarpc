//! Interpreter-side zk gas metering.
//!
//! Unzen runs on an instruction table whose every defined opcode is wrapped in [`Metered`], which
//! charges the step to the EVM's [`ZkGasMeter`](super::meter::ZkGasMeter). Metering therefore
//! lives in the table itself: it is identical with and without an inspector, and tracers need no
//! cooperation. Pre-Unzen forks keep evm2's base Shanghai tables and pay nothing for it.

use core::marker::PhantomData;

use evm2::{
    BaseEvmConfig, EvmConfig, EvmConfigSelector, ExecutionConfig, OpcodeConfig, SpecId,
    interpreter::{
        Gas, InstrStop, InterpreterState, Pc, Result, StackMut, instructions as instr, op,
        private::{Instruction, InstructionFlags, split_gas_state},
    },
};

use crate::{evm::TaikoEvmTypes, spec::TaikoSpecId};

use super::{
    ZkGasLimitError,
    meter::{ZkGasOutcome, is_spawn_opcode},
};

/// Selects the instruction table of each Taiko fork.
///
/// Every pre-Unzen fork runs evm2's base Shanghai table. Unzen runs [`UnzenZkGasConfig`], the base
/// Osaka table with every opcode metered.
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub struct TaikoConfigSelector(());

impl EvmConfigSelector<TaikoEvmTypes> for TaikoConfigSelector {
    /// The per-spec tables evm2 builds for the selector, which Taiko never selects at runtime.
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = BaseEvmConfig<BASE_SPEC_ID>;

    /// Returns the execution config of `spec_id`.
    fn execution_config(spec_id: TaikoSpecId) -> ExecutionConfig<TaikoEvmTypes> {
        match spec_id {
            TaikoSpecId::UNZEN => ExecutionConfig::for_config::<UnzenZkGasConfig>(),
            TaikoSpecId::GENESIS | TaikoSpecId::ONTAKE | TaikoSpecId::PACAYA | TaikoSpecId::SHASTA => {
                ExecutionConfig::for_config::<BaseEvmConfig<{ SpecId::SHANGHAI as u32 }>>()
            }
        }
    }
}

/// Unzen's instruction table: the base Osaka table with every defined opcode metered.
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub struct UnzenZkGasConfig(());

impl EvmConfig<TaikoEvmTypes> for UnzenZkGasConfig {
    /// Unzen executes with Osaka semantics.
    const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
    /// The metered Osaka opcode config.
    const OPCODE_CONFIG: &'static OpcodeConfig<TaikoEvmTypes> = &unzen_opcode_config();
}

/// Static gas of Unzen's table, which [`Metered`] charges itself: the base Osaka table's, and for
/// [`NOT_ACTIVATED`] the Amsterdam table's.
static UNZEN_STATIC_GAS: [u16; 256] = unzen_static_gas();

/// Opcodes revm's Osaka table defines but leaves inactive before Amsterdam (megarpc fix, from
/// Taiko's cross-client zk gas vectors): revm charges their static gas before halting
/// `NotActivated`, so the halt's zk gas is that static gas at the opcode's multiplier (the
/// fail-safe one). evm2's Osaka table leaves them undefined, which charges nothing.
pub(crate) const NOT_ACTIVATED: [u8; 4] = [op::SLOTNUM, op::DUPN, op::SWAPN, op::EXCHANGE];

/// Reads the static gas of every Unzen opcode from evm2's base tables.
const fn unzen_static_gas() -> [u16; 256] {
    let osaka = <BaseEvmConfig<{ SpecId::OSAKA as u32 }> as EvmConfig<TaikoEvmTypes>>::OPCODE_CONFIG;
    let amsterdam = <BaseEvmConfig<{ SpecId::AMSTERDAM as u32 }> as EvmConfig<TaikoEvmTypes>>::OPCODE_CONFIG;
    let mut table = [0; 256];
    let mut opcode = 0;
    while opcode < 256 {
        table[opcode] = osaka.static_gas(opcode as u8);
        opcode += 1;
    }
    let mut index = 0;
    while index < NOT_ACTIVATED.len() {
        let opcode = NOT_ACTIVATED[index];
        table[opcode as usize] = amsterdam.static_gas(opcode);
        index += 1;
    }
    table
}

/// Builds Unzen's opcode config: every opcode Osaka defines, wrapped in [`Metered`], plus the
/// [`NOT_ACTIVATED`] opcodes revm's Osaka table defines.
///
/// The list mirrors evm2's Osaka opcode table (`op_instr!` in `evm2::version`); the
/// `unzen_table_defines_exactly_the_osaka_opcodes` test pins that. `INVALID` (`0xfe`) cannot be
/// overridden; it halts before spending any gas, so its zk gas is zero either way. Static gas
/// moves into the wrapper, which needs the gas from before the static charge. CREATE2 runs
/// [`revm_order::create2`], which pays its initcode and memory gas before a missing salt halts.
const fn unzen_opcode_config() -> OpcodeConfig<TaikoEvmTypes> {
    /// The EVM type family every wrapped instruction runs on.
    type T = TaikoEvmTypes;

    let mut config = OpcodeConfig::<T>::base::<UnzenZkGasConfig>();
    macro_rules! metered {
        ($($name:ident => $instr:ty),* $(,)?) => {
            $( config.set_instruction::<Metered<$instr>>(op::$name, 0); )*
        };
    }
    metered! {
        STOP => instr::stop<T>, ADD => instr::add<T>, MUL => instr::mul<T>, SUB => instr::sub<T>,
        DIV => instr::div<T>, SDIV => instr::sdiv<T>, MOD => instr::rem<T>, SMOD => instr::smod<T>,
        ADDMOD => instr::addmod<T>, MULMOD => instr::mulmod<T>, EXP => instr::exp<T>,
        SIGNEXTEND => instr::signextend<T>, LT => instr::lt<T>, GT => instr::gt<T>, SLT => instr::slt<T>,
        SGT => instr::sgt<T>, EQ => instr::eq<T>, ISZERO => instr::iszero<T>, AND => instr::bitand<T>,
        OR => instr::bitor<T>, XOR => instr::bitxor<T>, NOT => instr::not<T>, BYTE => instr::byte<T>,
        SHL => instr::shl<T>, SHR => instr::shr<T>, SAR => instr::sar<T>, CLZ => instr::clz<T>,
        KECCAK256 => instr::keccak256<T>, ADDRESS => instr::address<T>, BALANCE => instr::balance<T>,
        ORIGIN => instr::origin<T>, CALLER => instr::caller<T>, CALLVALUE => instr::callvalue<T>,
        CALLDATALOAD => instr::calldataload<T>, CALLDATASIZE => instr::calldatasize<T>,
        CALLDATACOPY => instr::calldatacopy<T>, CODESIZE => instr::codesize<T>, CODECOPY => instr::codecopy<T>,
        GASPRICE => instr::gasprice<T>, EXTCODESIZE => instr::extcodesize<T>,
        EXTCODECOPY => instr::extcodecopy<T>, RETURNDATASIZE => instr::returndatasize<T>,
        RETURNDATACOPY => instr::returndatacopy<T>, EXTCODEHASH => instr::extcodehash<T>,
        BLOCKHASH => instr::blockhash<T>, COINBASE => instr::coinbase<T>, TIMESTAMP => instr::timestamp<T>,
        NUMBER => instr::block_number<T>, DIFFICULTY => instr::difficulty<T>, GASLIMIT => instr::gaslimit<T>,
        CHAINID => instr::chainid<T>, SELFBALANCE => instr::selfbalance<T>, BASEFEE => instr::basefee<T>,
        BLOBHASH => instr::blobhash<T>, BLOBBASEFEE => instr::blobbasefee<T>, POP => instr::pop<T>,
        MLOAD => instr::mload<T>, MSTORE => instr::mstore<T>, MSTORE8 => instr::mstore8<T>,
        SLOAD => instr::sload<T>, SSTORE => instr::sstore<T>, JUMP => instr::jump<T>, JUMPI => instr::jumpi<T>,
        PC => instr::pc<T>, MSIZE => instr::msize<T>, GAS => instr::gas<T>, JUMPDEST => instr::jumpdest<T>,
        TLOAD => instr::tload<T>, TSTORE => instr::tstore<T>, MCOPY => instr::mcopy<T>,
        PUSH0 => instr::push<T, 0>, PUSH1 => instr::push<T, 1>, PUSH2 => instr::push<T, 2>,
        PUSH3 => instr::push<T, 3>, PUSH4 => instr::push<T, 4>, PUSH5 => instr::push<T, 5>,
        PUSH6 => instr::push<T, 6>, PUSH7 => instr::push<T, 7>, PUSH8 => instr::push<T, 8>,
        PUSH9 => instr::push<T, 9>, PUSH10 => instr::push<T, 10>, PUSH11 => instr::push<T, 11>,
        PUSH12 => instr::push<T, 12>, PUSH13 => instr::push<T, 13>, PUSH14 => instr::push<T, 14>,
        PUSH15 => instr::push<T, 15>, PUSH16 => instr::push<T, 16>, PUSH17 => instr::push<T, 17>,
        PUSH18 => instr::push<T, 18>, PUSH19 => instr::push<T, 19>, PUSH20 => instr::push<T, 20>,
        PUSH21 => instr::push<T, 21>, PUSH22 => instr::push<T, 22>, PUSH23 => instr::push<T, 23>,
        PUSH24 => instr::push<T, 24>, PUSH25 => instr::push<T, 25>, PUSH26 => instr::push<T, 26>,
        PUSH27 => instr::push<T, 27>, PUSH28 => instr::push<T, 28>, PUSH29 => instr::push<T, 29>,
        PUSH30 => instr::push<T, 30>, PUSH31 => instr::push<T, 31>, PUSH32 => instr::push<T, 32>,
        DUP1 => instr::dup<T, 1>, DUP2 => instr::dup<T, 2>, DUP3 => instr::dup<T, 3>,
        DUP4 => instr::dup<T, 4>, DUP5 => instr::dup<T, 5>, DUP6 => instr::dup<T, 6>,
        DUP7 => instr::dup<T, 7>, DUP8 => instr::dup<T, 8>, DUP9 => instr::dup<T, 9>,
        DUP10 => instr::dup<T, 10>, DUP11 => instr::dup<T, 11>, DUP12 => instr::dup<T, 12>,
        DUP13 => instr::dup<T, 13>, DUP14 => instr::dup<T, 14>, DUP15 => instr::dup<T, 15>,
        DUP16 => instr::dup<T, 16>, SWAP1 => instr::swap<T, 1>, SWAP2 => instr::swap<T, 2>,
        SWAP3 => instr::swap<T, 3>, SWAP4 => instr::swap<T, 4>, SWAP5 => instr::swap<T, 5>,
        SWAP6 => instr::swap<T, 6>, SWAP7 => instr::swap<T, 7>, SWAP8 => instr::swap<T, 8>,
        SWAP9 => instr::swap<T, 9>, SWAP10 => instr::swap<T, 10>, SWAP11 => instr::swap<T, 11>,
        SWAP12 => instr::swap<T, 12>, SWAP13 => instr::swap<T, 13>, SWAP14 => instr::swap<T, 14>,
        SWAP15 => instr::swap<T, 15>, SWAP16 => instr::swap<T, 16>, LOG0 => instr::log<T, 0>,
        LOG1 => instr::log<T, 1>, LOG2 => instr::log<T, 2>, LOG3 => instr::log<T, 3>,
        LOG4 => instr::log<T, 4>, CREATE => instr::create<T, false>, CALL => instr::call<T>,
        CALLCODE => instr::callcode<T>, RETURN => instr::r#return<T>, DELEGATECALL => instr::delegatecall<T>,
        CREATE2 => revm_order::create2, STATICCALL => instr::staticcall<T>, REVERT => instr::revert<T>,
        SELFDESTRUCT => instr::selfdestruct<T>,
        SLOTNUM => revm_order::not_activated, DUPN => revm_order::not_activated,
        SWAPN => revm_order::not_activated, EXCHANGE => revm_order::not_activated,
    }
    config
}

/// Instructions that halt where revm halts, so the halted step spends (and meters) what revm's
/// did (megarpc fix, from Taiko's cross-client zk gas vectors). evm2's `#[instruction]` macro
/// expands to `unsafe` code (splitting the gas counter from the interpreter state).
#[allow(unsafe_code)]
pub(crate) mod revm_order {
    use evm2::{
        EvmFeatures,
        interpreter::{Gas, InstrStop, InterpreterState, StackMut, instructions::create_with},
        utils::WordExt,
    };
    use evm2_macros::instruction;

    use crate::evm::TaikoEvmTypes;

    /// An opcode revm's Osaka table defines but leaves inactive: its static gas (charged by
    /// [`super::Metered`]) is spent, then it halts.
    #[instruction(EvmTypes = TaikoEvmTypes)]
    pub(crate) fn not_activated(cx: _) -> Result {
        let _ = cx;
        Err(InstrStop::NotActivated)
    }

    /// CREATE2 as revm orders it: the salt is popped after the initcode and memory charges, so
    /// with three stack items those charges are spent before the underflow halts.
    #[instruction(EvmTypes = TaikoEvmTypes, no_stack_preamble, hooked)]
    pub(crate) fn create2(cx: _) -> Result {
        if stack.len() == 3 {
            return missing_salt(&stack, cx.gas, cx.state);
        }
        create_with(stack, cx.gas, cx.state, true, |_, _, _| Ok(()), |_, _, _, _| Ok(()))
    }

    /// revm's CREATE2 up to its salt pop, on a stack holding only value, offset and length.
    fn missing_salt(
        stack: &StackMut<'_>,
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, TaikoEvmTypes>,
    ) -> Result<(), InstrStop> {
        if state.is_static() {
            return Err(InstrStop::StateChangeDuringStaticCall);
        }
        let [_value, offset, len] = stack.peekn::<3>().ok_or(InstrStop::StackUnderflow)?;
        let len = len.to_usize()?;
        if len != 0 {
            if state.feature(EvmFeatures::EIP3860) {
                if len > state.version().max_initcode_size {
                    return Err(InstrStop::CreateInitCodeSizeLimit);
                }
                gas.spend(state.gas_params().initcode_cost(len))?;
            }
            let offset = offset.to_usize()?;
            state.resize_memory(gas, offset, len)?;
        }
        Err(InstrStop::StackUnderflow)
    }
}

/// An instruction that charges its step to the EVM's zk gas meter.
///
/// It reproduces the per-step charge of alethia-reth's revm-era metering loop:
///
/// - The raw gas of a step is the gas it spent, static gas included (the wrapper charges the
///   static gas itself, so it sees the gas from before that charge).
/// - An `OutOfGas` halt forfeits all remaining gas, and that forfeiture is part of the step's
///   charge: revm's `Interpreter::halt` spends it, pre-2.4.0 revm called `halt_oog()` inside the
///   step, and taiko-geth's zk mirror follows that reference behavior. Other halts charge only the
///   gas spent before them.
/// - A CALL/CREATE-family opcode that dispatched its message (it completes without halting) is
///   charged the schedule's fixed spawn estimate instead of its measured gas, which here includes
///   the child's. revm suspended these steps with the child as the next frame.
/// - A step that would exceed the block budget aborts the transaction with [`ZkGasLimitError`].
///
/// These totals feed `header.difficulty` on Unzen, so any drift here is a consensus change.
#[allow(missing_debug_implementations)]
pub struct Metered<I>(PhantomData<fn() -> I>);

impl<I: Instruction<TaikoEvmTypes>> Instruction<TaikoEvmTypes> for Metered<I> {
    /// The wrapped instruction's flags; the wrapper always needs the live gas.
    const FLAGS: InstructionFlags = I::FLAGS.union(InstructionFlags::DYNAMIC_GAS);

    /// Charges the static gas, runs the wrapped instruction and charges the step's zk gas.
    #[inline(always)]
    fn execute(pc: &mut Pc, stack: StackMut<'_>, state: &mut InterpreterState<'_, '_, TaikoEvmTypes>) -> Result {
        let opcode = pc.op();
        let gas = gas_mut(state);
        let gas_before = gas.remaining();
        let result = match gas.spend(u64::from(UNZEN_STATIC_GAS[usize::from(opcode)])) {
            Ok(()) => I::execute(pc, stack, state),
            Err(stop) => Err(stop),
        };
        charge_step(state, opcode, gas_before, result)
    }
}

/// Returns the frame's gas.
#[inline(always)]
fn gas_mut<'s>(state: &'s mut InterpreterState<'_, '_, TaikoEvmTypes>) -> &'s mut Gas {
    // SAFETY: only the gas half of the split is returned, so the state is not accessed through
    // the other half while the gas reference lives.
    unsafe { split_gas_state(state).0 }
}

/// Charges one step's zk gas and returns the step result, or the abort when the charge does not
/// fit the block budget.
#[inline(always)]
fn charge_step(
    state: &mut InterpreterState<'_, '_, TaikoEvmTypes>,
    opcode: u8,
    gas_before: u64,
    result: Result,
) -> Result {
    // A fatal error, such as a nested zk gas abort, already ends the transaction.
    if result == Err(InstrStop::FatalExternalError) {
        return result;
    }
    let spawned = result.is_ok() && is_spawn_opcode(opcode);
    let raw_gas = if spawned { 0 } else { step_gas(state, gas_before, result) };
    let Some(meter) = state.host().ext_mut().zk_gas_meter.as_mut() else {
        return result;
    };
    let charge = if spawned { meter.charge_spawn_opcode(opcode) } else { meter.charge_opcode(opcode, raw_gas) };
    match charge {
        Ok(()) => result,
        Err(ZkGasOutcome::LimitExceeded) => Err(state.fail(ZkGasLimitError::execution_error())),
    }
}

/// Returns the raw gas a step spent, as revm's metering loop measured it.
///
/// evm2 halts out of gas on a failed charge that already wrapped the remaining gas, while revm
/// left the gas as it was before the failed charge. An `OutOfGas` halt spends everything either
/// way; a `MemoryOOG` halt is undone by [`memory_oog_step_gas`].
#[inline(always)]
fn step_gas(state: &mut InterpreterState<'_, '_, TaikoEvmTypes>, gas_before: u64, result: Result) -> u64 {
    match result {
        Err(InstrStop::OutOfGas) => gas_before,
        Err(InstrStop::MemoryOOG) => memory_oog_step_gas(state, gas_before),
        _ => gas_before.saturating_sub(gas_mut(state).remaining()),
    }
}

/// Returns the raw gas of a step that halted on a memory expansion it could not pay for.
///
/// revm did not spend all gas on `MemoryOOG`, and its failed charge spent nothing. evm2 already
/// recorded the new expansion cost and wrapped the remaining gas by it, but never grew the memory,
/// so the failed charge is the recorded cost minus the cost of the memory the frame holds. A
/// `MemoryOOG` without a charge (an offset overflow) leaves both equal.
#[cold]
#[inline(never)]
fn memory_oog_step_gas(state: &mut InterpreterState<'_, '_, TaikoEvmTypes>, gas_before: u64) -> u64 {
    let gas = gas_mut(state);
    let remaining = gas.remaining();
    let recorded_memory_cost = gas.memory().expansion_cost;
    let memory_words = state.memory().len() / 32;
    let paid_memory_cost = state.gas_params().memory_cost(memory_words);
    let failed_charge = recorded_memory_cost.wrapping_sub(paid_memory_cost);
    gas_before.saturating_sub(remaining.wrapping_add(failed_charge))
}
