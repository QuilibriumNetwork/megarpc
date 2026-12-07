//! ArbOS's precompiles (Nitro v2.0.8 `precompiles/`), called as the geth fork calls them: with
//! the address they act as (the caller's own for DELEGATECALL and CALLCODE), the caller, the value
//! and whether the call is static, one deeper than the calling frame.
//!
//! `Precompile.Call`'s rules: a call without a known method, or to a method its ArbOS version
//! hasn't reached, reverts taking all its gas, as do a view method called through a delegate, a
//! write in a static call, value sent to a method that isn't payable and arguments that don't
//! decode. The arguments cost 3 gas a word, as does the result; storage costs ArbOS's prices.
//! A Solidity error reverts with its data, keeping the gas left; any other error takes it all.
//! ArbOwner's methods are for chain owners only, cost them nothing, and log `OwnerActs`.

#[allow(clippy::too_many_arguments)]
pub mod contracts;

use std::borrow::Cow;

use alloy_primitives::{Address, B256, Bytes, LogData, U256};
use alloy_sol_types::SolEvent;
use evm2::evm::precompile::PrecompileOutput;
use evm2::interpreter::{GasTracker, Message, MessageKind};
use evm2::precompiles::{Precompile, PrecompileError, PrecompileHalt, PrecompileId, PrecompileMap};

use super::ArbEvmTypes;
use crate::arbos::{ArbError, ArbosState, Burner, Ctx, Res};
use crate::precompiles::{ARB_DEBUG, ARB_OWNER};

type Evm<'a> = evm2::Evm<'a, ArbEvmTypes>;

/// geth's `CopyGas`: per word of arguments and of results.
const COPY_GAS: u64 = 3;
const LOG_GAS: u64 = 375;
const LOG_TOPIC_GAS: u64 = 375;
const LOG_DATA_GAS: u64 = 8;

const fn words(len: usize) -> u64 {
    (len as u64).div_ceil(32)
}

/// A method's state mutability, ordered as Nitro's `purity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Purity {
    Pure,
    View,
    Write,
    Payable,
}

/// A method: its selector, mutability and the ArbOS version it arrived in.
#[derive(Clone, Copy, Debug)]
pub struct Method {
    pub selector: [u8; 4],
    pub purity: Purity,
    /// The first ArbOS version (the state's) the method answers at.
    pub version: u64,
    /// The last, from ArbOS 31's windows (`ArbWasmCache.cacheCodehash`, ArbOS 30 only);
    /// `u64::MAX` for none.
    pub until: u64,
}

/// A precompile's implementation: a method's ABI-encoded result for its selector and arguments.
pub type Handler = fn(&mut Call<'_, '_>, [u8; 4], &[u8]) -> Res<Vec<u8>>;

/// A precompile's methods and their implementation.
pub struct Contract {
    pub methods: &'static [Method],
    pub call: Handler,
}

/// What a call sees of the EVM and the transaction, read before it runs.
#[derive(Clone, Debug)]
pub struct Env {
    pub arbos_version: u64,
    pub block_number: u64,
    pub timestamp: u64,
    pub base_fee: U256,
    pub chain_id: U256,
    pub origin: Address,
    /// The callers of the frames below, outermost first (`TxProcessor.Callers`).
    pub callers: Vec<Address>,
    pub top_tx_type: Option<u8>,
    pub current_retryable: Option<B256>,
    pub current_refund_to: Option<Address>,
    pub poster_fee: U256,
    pub l1_block_number: u64,
}

/// How the precompile was called (`AdvancedPrecompileCall`).
#[derive(Clone, Copy, Debug)]
pub struct CallInfo {
    pub precompile: Address,
    pub acting_as: Address,
    pub caller: Address,
    pub value: U256,
    /// Only a STATICCALL straight to the precompile.
    pub read_only: bool,
    /// A CALL made in a static context (inside a STATICCALL's frame).
    pub call_in_static: bool,
    /// geth's `evm.Depth()` inside the call (the calling frame's, plus one).
    pub depth: usize,
}

/// A running call: its environment, ArbOS's state and the gas it burns.
pub struct Call<'h, 'e> {
    pub env: &'e Env,
    pub info: &'e CallInfo,
    pub ctx: Ctx<'h>,
    state: Option<ArbosState>,
}

impl Call<'_, '_> {
    /// ArbOS's state, opened for any method that isn't pure.
    pub fn state(&self) -> Res<ArbosState> {
        self.state.clone().ok_or_else(|| ArbError::Fatal("a pure method used ArbOS's state".into()))
    }

    /// Burns `gas` of computation.
    pub fn burn(&mut self, gas: u64) -> Res<()> {
        self.ctx.burner.burn(gas)
    }

    /// Burns `gas`, a charge to resource `kind`.
    pub fn burn_as(&mut self, kind: usize, gas: u64) -> Res<()> {
        self.ctx.burn(kind, gas)
    }

    /// Emits one of the precompile's events, charged as a LOG (375, 375 a topic, 8 a byte), all
    /// history growth.
    pub fn emit(&mut self, event: &impl SolEvent) -> Res<()> {
        let log = event.encode_log_data();
        self.burn_as(crate::multigas::HISTORY_GROWTH, event_cost(&log))?;
        self.ctx.host.emit(self.info.precompile, log.topics().to_vec(), log.data);
        Ok(())
    }

    /// Whether the caller's caller is the transaction's origin (`isTopLevel`).
    pub fn is_top_level(&self) -> bool {
        let depth = self.info.depth;
        depth < 2 || self.env.callers.get(depth - 2) == Some(&self.env.origin)
    }
}

fn event_cost(log: &LogData) -> u64 {
    LOG_GAS + LOG_TOPIC_GAS * log.topics().len() as u64 + LOG_DATA_GAS * log.data.len() as u64
}

/// A call's outcome, as `Precompile.Call` returns it.
#[derive(Debug)]
enum Outcome {
    Return {
        output: Vec<u8>,
        gas_left: u64,
    },
    Revert {
        output: Vec<u8>,
        gas_left: u64,
    },
    /// A Go error: the call fails taking all its gas.
    Error(String),
    Fatal(String),
}

const fn revert_all() -> Outcome {
    Outcome::Revert { output: Vec::new(), gas_left: 0 }
}

pub const ADDRESSES: [(Address, &str); 14] = [
    (crate::precompiles::ARB_SYS, "ArbSys"),
    (crate::precompiles::ARB_INFO, "ArbInfo"),
    (crate::precompiles::ARB_ADDRESS_TABLE, "ArbAddressTable"),
    (crate::precompiles::ARB_BLS, "ArbBLS"),
    (crate::precompiles::ARB_FUNCTION_TABLE, "ArbFunctionTable"),
    (crate::precompiles::ARBOS_TEST, "ArbosTest"),
    (crate::precompiles::ARB_OWNER_PUBLIC, "ArbOwnerPublic"),
    (crate::precompiles::ARB_GAS_INFO, "ArbGasInfo"),
    (crate::precompiles::ARB_AGGREGATOR, "ArbAggregator"),
    (crate::precompiles::ARB_RETRYABLE_TX, "ArbRetryableTx"),
    (crate::precompiles::ARB_STATISTICS, "ArbStatistics"),
    (ARB_OWNER, "ArbOwner"),
    (ARB_DEBUG, "ArbDebug"),
    (crate::tx::ARBOS_ADDRESS, "ArbosActs"),
];

/// Adds ArbOS's precompiles to a table of Ethereum's: those of ArbOS 30 (ArbWasm and
/// ArbWasmCache) from 30, ArbNativeTokenManager from 41 and ArbFilteredTransactionsManager from
/// 60, the block context's version.
pub fn install(map: &mut PrecompileMap<ArbEvmTypes>, arbos: u64) {
    for (address, name) in ADDRESSES {
        map.insert(Precompile::new(address, PrecompileId::Custom(Cow::Borrowed(name)), run));
    }
    if arbos >= 30 {
        for (address, name) in
            [(crate::precompiles::ARB_WASM, "ArbWasm"), (crate::precompiles::ARB_WASM_CACHE, "ArbWasmCache")]
        {
            map.insert(Precompile::new(address, PrecompileId::Custom(Cow::Borrowed(name)), run));
        }
    }
    // ArbOS 41 on: cold below.
    if arbos >= 41 {
        let (address, name) = (crate::precompiles::ARB_NATIVE_TOKEN_MANAGER, "ArbNativeTokenManager");
        map.insert(Precompile::new(address, PrecompileId::Custom(Cow::Borrowed(name)), run));
    }
    // ArbOS 60 on.
    if arbos >= 60 {
        let (address, name) = (crate::precompiles::ARB_FILTERED_TRANSACTIONS_MANAGER, "ArbFilteredTransactionsManager");
        map.insert(Precompile::new(address, PrecompileId::Custom(Cow::Borrowed(name)), run));
    }
}

fn run(
    evm: &mut Evm<'_>,
    message: &Message<ArbEvmTypes>,
    gas: &mut GasTracker,
) -> Result<PrecompileOutput, PrecompileError> {
    let input = evm.message_input(message).to_vec();
    let supplied = gas.remaining();
    let info = CallInfo {
        precompile: message.code_address,
        acting_as: message.destination,
        caller: message.caller,
        value: message.value,
        read_only: message.kind == MessageKind::StaticCall,
        call_in_static: message.kind == MessageKind::Call && message.caller_is_static,
        depth: usize::from(message.depth) + 1,
    };
    let env = match read_env(evm) {
        Ok(env) => env,
        Err(e) => return Err(PrecompileError::Fatal(fatal(e))),
    };
    let outcome = if info.precompile == ARB_DEBUG {
        Outcome::Error("debug precompiles are disabled".into())
    } else if info.precompile == ARB_OWNER {
        owner_call(evm, &env, &info, &input, supplied)
    } else if info.precompile == crate::precompiles::ARB_FILTERED_TRANSACTIONS_MANAGER {
        filterer_call(evm, &env, &info, &input, supplied)
    } else {
        dispatch(evm, &env, &info, &input, supplied)
    };
    if tracing::enabled!(tracing::Level::DEBUG) {
        let kind = match &outcome {
            Outcome::Return { .. } => "return",
            Outcome::Revert { .. } => "revert",
            Outcome::Error(_) => "error",
            Outcome::Fatal(_) => "fatal",
        };
        let selector = input.get(..4).map(alloy_primitives::hex::encode).unwrap_or_default();
        tracing::debug!(precompile = %info.precompile, selector, kind, version = env.arbos_version, "precompile call");
    }
    let spend = |gas: &mut GasTracker, gas_left: u64| {
        gas.spend(supplied.saturating_sub(gas_left)).expect("a call spends at most its gas");
    };
    match outcome {
        Outcome::Return { output, gas_left } => {
            spend(gas, gas_left);
            Ok(PrecompileOutput::new(output.into()))
        }
        Outcome::Revert { output, gas_left } => {
            spend(gas, gas_left);
            Err(PrecompileError::Revert(output.into()))
        }
        Outcome::Error(reason) => {
            gas.spend_all();
            Err(PrecompileError::Halt(PrecompileHalt::Other(Cow::Owned(reason))))
        }
        Outcome::Fatal(reason) => Err(PrecompileError::Fatal(fatal(reason))),
    }
}

fn fatal(reason: impl std::fmt::Display) -> evm2::AnyError {
    evm2::AnyError::new(ArbError::Fatal(reason.to_string()))
}

fn read_env(evm: &mut Evm<'_>) -> Res<Env> {
    let arbos_version = ArbosState::open(&mut Ctx::system(evm))?.version;
    let block = evm.block();
    let (block_number, timestamp, base_fee) = (
        u64::try_from(block.number).unwrap_or(u64::MAX),
        u64::try_from(block.timestamp).unwrap_or(u64::MAX),
        block.basefee,
    );
    let tx = evm.tx_env();
    let (origin, chain_id, l1_block_number) = (tx.origin, tx.chain_id, tx.ext.l1_block_number);
    let ext = evm.ext();
    Ok(Env {
        arbos_version,
        block_number,
        timestamp,
        base_fee,
        chain_id,
        origin,
        callers: evm.frame_callers().to_vec(),
        top_tx_type: ext.top_tx_type,
        current_retryable: ext.current_retryable,
        current_refund_to: ext.current_refund_to,
        poster_fee: ext.poster_fee,
        l1_block_number,
    })
}

/// `Precompile.Call`.
fn dispatch(evm: &mut Evm<'_>, env: &Env, info: &CallInfo, input: &[u8], supplied: u64) -> Outcome {
    let Some(contract) = contracts::contract(info.precompile) else {
        return Outcome::Fatal(format!("no precompile at {}", info.precompile));
    };
    let Some(selector) = input.get(..4).map(|s| <[u8; 4]>::try_from(s).expect("four bytes")) else {
        return revert_all();
    };
    let Some(method) = contract.methods.iter().find(|m| m.selector == selector) else { return revert_all() };
    if env.arbos_version < method.version
        || env.arbos_version > method.until
        || (method.purity >= Purity::View && info.acting_as != info.precompile)
        || (method.purity >= Purity::Write && info.read_only)
        || (method.purity < Purity::Payable && !info.value.is_zero())
    {
        return revert_all();
    }
    // The latest release opens ArbOS's state before charging for the arguments, at every version.
    let mut ctx = Ctx::new(evm, Burner::call(supplied, method.purity <= Purity::View));
    let state = if method.purity == Purity::Pure {
        None
    } else {
        match ArbosState::open(&mut ctx) {
            Ok(state) => Some(state),
            Err(ArbError::Database(e) | ArbError::Fatal(e)) => return Outcome::Fatal(e),
            Err(e) => return Outcome::Error(e.to_string()),
        }
    };
    // A write reached by CALL inside a static frame costs the per-transaction gas limit, read for
    // it (at every version, the limit 0 before ArbOS 50, so 800 then).
    if let (Some(state), true) = (&state, method.purity >= Purity::Write && info.call_in_static) {
        let charged = state.l2_pricing().per_tx_gas_limit(&mut ctx).and_then(|limit| ctx.burner.burn(limit));
        match charged {
            Ok(()) => {}
            Err(ArbError::Database(e) | ArbError::Fatal(e)) => return Outcome::Fatal(e),
            Err(e) => {
                // All of the call's gas, as computation.
                ctx.host.multigas_clear();
                return Outcome::Error(e.to_string());
            }
        }
    }
    // The arguments' copy is L2 calldata.
    if ctx.burn(crate::multigas::L2_CALLDATA, COPY_GAS * words(input.len() - 4)).is_err() {
        // The state's 800 isn't kept: all the gas is computation.
        ctx.host.multigas_clear();
        return revert_all();
    }
    let mut call = Call { env, info, ctx, state };
    let result = (contract.call)(&mut call, selector, &input[4..]);
    let mut burner = call.ctx.burner;
    match result {
        Ok(output) => {
            if burner.burn(COPY_GAS * words(output.len())).is_err() {
                return revert_all();
            }
            Outcome::Return { output, gas_left: burner.gas_left.unwrap_or_default() }
        }
        // A Solidity error: its data, with the gas left after its copying.
        Err(ArbError::Revert(output)) => {
            if burner.burn(COPY_GAS * words(output.len())).is_err() {
                return revert_all();
            }
            Outcome::Revert { output: output.to_vec(), gas_left: burner.gas_left.unwrap_or_default() }
        }
        // Arguments that don't decode: all the gas is computation. A method's denial that consumes
        // all keeps what it charged, the rest computation.
        Err(ArbError::BadInput) => {
            call.ctx.host.multigas_clear();
            revert_all()
        }
        Err(ArbError::ConsumeAll(_)) => revert_all(),
        Err(ArbError::Database(e) | ArbError::Fatal(e)) => Outcome::Fatal(e),
        // From ArbOS 11, a method's own error reverts with no data and keeps the gas left
        // (`ArbAddressTable.lookup` of an unknown address, `ArbAggregator.getFeeCollector` of a
        // non-poster). Running out inside the method is such a revert too, with nothing left: the
        // same as a halt for an ordinary call, but an owner's or filterer's call gets its gas back.
        Err(_) if env.arbos_version >= 11 => {
            Outcome::Revert { output: Vec::new(), gas_left: burner.gas_left.unwrap_or_default() }
        }
        Err(e) => Outcome::Error(e.to_string()),
    }
}

/// `OwnerPrecompile.Call`: only a chain owner may call, at no charge; a successful call logs
/// `OwnerActs(method, owner, input)`.
fn owner_call(evm: &mut Evm<'_>, env: &Env, info: &CallInfo, input: &[u8], supplied: u64) -> Outcome {
    {
        let mut ctx = Ctx::new(evm, Burner::call(supplied, false));
        let is_owner =
            ArbosState::open(&mut ctx).and_then(|state| state.chain_owners().is_member(&mut ctx, info.caller));
        match is_owner {
            Ok(true) => {}
            // The gate's reads stay recorded; the rest is computation.
            Ok(false) => return Outcome::Error("unauthorized caller to access-controlled method".into()),
            Err(ArbError::Database(e) | ArbError::Fatal(e)) => return Outcome::Fatal(e),
            Err(e) => return Outcome::Error(e.to_string()),
        }
    }
    let outcome = dispatch(evm, env, info, input, supplied);
    // An owner's call charges nothing, so records nothing.
    crate::arbos::Host::multigas_clear(evm);
    match outcome {
        Outcome::Return { output, .. } if info.read_only => Outcome::Return { output, gas_left: supplied },
        Outcome::Return { output, .. } => {
            let acts = contracts::ArbOwner::OwnerActs {
                method: alloy_primitives::FixedBytes(input[..4].try_into().expect("a method ran")),
                owner: info.caller,
                data: Bytes::copy_from_slice(input),
            };
            let log = acts.encode_log_data();
            crate::arbos::Host::emit(evm, ARB_OWNER, log.topics().to_vec(), log.data);
            Outcome::Return { output, gas_left: supplied }
        }
        Outcome::Revert { output, .. } => Outcome::Revert { output, gas_left: supplied },
        other => other,
    }
}

/// ArbFilteredTransactionsManager's charging: the version and the caller's membership read first
/// (1,600, which a call must have); then a filterer pays nothing and anyone else exactly 1,600,
/// except that a write reached by CALL inside a static frame fails with all the gas.
fn filterer_call(evm: &mut Evm<'_>, env: &Env, info: &CallInfo, input: &[u8], supplied: u64) -> Outcome {
    let is_filterer = {
        let mut ctx = Ctx::new(evm, Burner::call(supplied, false));
        let member =
            ArbosState::open(&mut ctx).and_then(|state| state.transaction_filterers().is_member(&mut ctx, info.caller));
        match member {
            Ok(member) => member,
            Err(ArbError::Database(e) | ArbError::Fatal(e)) => return Outcome::Fatal(e),
            Err(e) => return Outcome::Error(e.to_string()),
        }
    };
    let gas_left = if is_filterer { supplied } else { supplied - 1_600 };
    let outcome = dispatch(evm, env, info, input, supplied);
    // A filterer's call records nothing, anyone else's its 1,600 as a storage read.
    crate::arbos::Host::multigas_clear(evm);
    if !is_filterer {
        crate::arbos::Host::multigas(evm, crate::multigas::STORAGE_ACCESS_READ, 1_600);
    }
    match outcome {
        Outcome::Return { output, .. } => Outcome::Return { output, gas_left },
        Outcome::Revert { output, .. } => Outcome::Revert { output, gas_left },
        // Only a write reached by CALL inside a static frame fails, taking all the gas.
        failure => failure,
    }
}
