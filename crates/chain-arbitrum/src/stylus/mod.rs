//! Stylus (ArbOS 30 on): WebAssembly programs that run beside EVM contracts.
//!
//! A call whose code has a Stylus program prefix (the geth fork's
//! `IsStylusDeployableProgramPrefix`, [`crate::evm::is_stylus_program`]) runs here instead of in
//! the EVM interpreter: evm2 hands such frames to [`StylusRunner`], the place the geth fork's
//! `ProcessingHook.ExecuteWASM` takes.
//!
//! What Stylus does beyond the geth fork is here: activation ([`activate`], [`compile`], [`wavm`]),
//! and a program's frame, its run ([`runtime`]) and its host imports ([`host`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use alloy_primitives::B256;
use evm2::interpreter::{InstrStop, Interpreter, MessageKind};
use evm2::{EvmTypesHost, ExecutionError, InterpreterRunner};

use crate::arbos::programs::{ProgramEntry, StylusParams, check_active, memory_charge};
use crate::arbos::{ArbError, ArbosState, Ctx};
use crate::evm::{ArbEvmTypes, is_stylus_program};
use runtime::{Instance, Outcome, Trap};

/// Runs the frames of Stylus programs (evm2's interpreter runner).
#[derive(Debug, Default, Clone, Copy)]
pub struct StylusRunner;

fn fatal(why: impl std::fmt::Display) -> ExecutionError {
    ExecutionError::Fatal(evm2::AnyError::new(ArbError::Fatal(why.to_string())))
}

/// Instrumented modules by code hash and Stylus version: compiling a program again for each
/// call is the slow part of running it.
type ModuleCache = Mutex<HashMap<(B256, u16), Arc<compile::Module>>>;

fn modules() -> &'static ModuleCache {
    static MODULES: OnceLock<ModuleCache> = OnceLock::new();
    MODULES.get_or_init(Default::default)
}

/// A program's WebAssembly from its code: a classic program's, or a root's from its fragments
/// (ArbOS 60 on), read freely (the call pays for them at activation).
fn program_wasm(host: &mut evm2::Evm<'_, ArbEvmTypes>, code: &[u8], params: &StylusParams) -> Result<Vec<u8>, String> {
    let limit = params.max_wasm_size.max(262_144) as usize;
    if code.starts_with(&[0xef, 0xf0, 0x00]) {
        if code[3] != 0 {
            return Err(format!("dictionary {} isn't available", code[3]));
        }
        return crate::compress::brotli_decompress(&code[4..], limit);
    }
    // A root.
    let length = u32::from_be_bytes(code.get(4..8).ok_or("a short root")?.try_into().expect("four bytes")) as usize;
    let mut compressed = Vec::new();
    for address in code[8..].chunks(20).map(alloy_primitives::Address::from_slice) {
        let piece = crate::arbos::Host::code(host, address).map_err(|e| e.to_string())?;
        compressed.extend_from_slice(piece.get(3..).ok_or("a short fragment")?);
    }
    crate::compress::brotli_decompress(&compressed, length)
}

fn module_of(
    host: &mut evm2::Evm<'_, ArbEvmTypes>,
    code: &[u8],
    codehash: B256,
    entry: &ProgramEntry,
    params: &StylusParams,
    arbos: u64,
) -> Result<Arc<compile::Module>, String> {
    let key = (codehash, entry.version);
    if let Some(module) = modules().lock().expect("the module cache").get(&key) {
        return Ok(module.clone());
    }
    let wasm = program_wasm(host, code, params)?;
    let module = Arc::new(compile::analyze(&wasm, entry.version, arbos, u32::MAX).map_err(|e| e.0)?);
    let mut cache = modules().lock().expect("the module cache");
    if cache.len() >= 512 {
        cache.clear();
    }
    cache.insert(key, module.clone());
    Ok(module)
}

/// EVM memory gas for return data.
fn memory_gas(len: usize) -> u64 {
    let words = (len as u64).div_ceil(32);
    3 * words + words * words / 512
}

impl InterpreterRunner<ArbEvmTypes> for StylusRunner {
    fn run<'frame, 'host>(
        &self,
        interpreter: &mut Interpreter<'frame, 'host, ArbEvmTypes>,
        host: &mut <ArbEvmTypes as EvmTypesHost>::Host<'host>,
    ) -> Option<InstrStop> {
        let arbos = host.ext().arbos_version;
        if !is_stylus_program(interpreter.original_bytecode_slice(), arbos) {
            return None;
        }
        Some(match run_program(interpreter, host, arbos) {
            Ok(stop) => stop,
            Err(error) => interpreter.fail(error),
        })
    }
}

/// A program's frame.
fn run_program(
    interpreter: &mut Interpreter<'_, '_, ArbEvmTypes>,
    host: &mut evm2::Evm<'_, ArbEvmTypes>,
    arbos: u64,
) -> Result<InstrStop, ExecutionError> {
    let code = interpreter.original_bytecode_slice().to_vec();
    let codehash = interpreter.original_bytecode_hash();
    let message = interpreter.message();
    let (address, caller, value, kind) = (message.destination, message.caller, message.value, message.kind);
    let is_static = kind == MessageKind::StaticCall || message.caller_is_static;
    let depth = message.depth;
    let now = u64::try_from(host.block().timestamp).unwrap_or(u64::MAX);

    // The entry checks, unmetered.
    let (params, entry) = {
        let mut ctx = Ctx::system(host);
        let state = ArbosState::open(&mut ctx).map_err(fatal)?;
        let programs = state.programs();
        let params = programs.params(&mut ctx, arbos).map_err(fatal)?;
        let entry = programs.entry(&mut ctx, codehash).map_err(fatal)?;
        programs.module_hash(&mut ctx, codehash).map_err(fatal)?;
        (params, entry)
    };
    let gas = interpreter.gas_mut();
    let start_gas = gas.remaining();
    // Failing the entry checks, the frame's gas is all computation, as any failed frame's.
    if check_active(&entry, &params, now).is_err() {
        gas.spend_all();
        return Ok(InstrStop::OutOfGas);
    }
    // A Stylus frame: what it used beyond its record is WASM computation, once its setup is paid
    // (from ArbOS 61 even when it isn't).
    host.ext_mut().multigas.mark_stylus(false);

    // The recent programs, then the init charge.
    let recent = arbos >= 60 && host.ext_mut().recent_programs.insert(codehash, params.block_cache_size);
    let cached = entry.cached || recent;
    let (open, ever) = (host.ext().stylus_open_pages, host.ext().stylus_ever_pages);
    let (memory_cost, new_open, new_ever) = memory_charge(&params, open, ever, entry.footprint);
    let init = if entry.version == 1 {
        if cached { params.cached_gas(&entry) } else { params.init_gas(&entry) }
    } else {
        params.cached_gas(&entry).saturating_add(if cached { 0 } else { params.init_gas(&entry) })
    };
    let cost = memory_cost.saturating_add(init);
    let gas = interpreter.gas_mut();
    let over_pages = arbos >= 59 && params.page_limit > 0 && open.saturating_add(entry.footprint) > params.page_limit;
    if over_pages || cost > gas.remaining() {
        gas.spend_all();
        if arbos >= 61 {
            host.ext_mut().multigas.mark_stylus(true);
        }
        return Ok(InstrStop::OutOfGas);
    }
    gas.set_remaining(gas.remaining() - cost);
    host.ext_mut().multigas.mark_stylus(true);
    let ext = host.ext_mut();
    ext.stylus_open_pages = new_open;
    ext.stylus_ever_pages = new_ever;

    // The run.
    let module = module_of(host, &code, codehash, &entry, &params, arbos).map_err(fatal)?;
    let price = u64::from(params.ink_price.max(1));
    let ink = interpreter.gas_mut().remaining().saturating_mul(price);
    let reentrant = host
        .frame_stack()
        .iter()
        .filter(|(at, kind)| *at == address && !matches!(kind, MessageKind::DelegateCall | MessageKind::CallCode))
        .count()
        > 1;
    let calldata = interpreter.input().to_vec();
    let len = calldata.len() as u32;
    let (outcome, outs, ink_left, refund) = {
        let mut instance =
            Instance::new(&module, entry.version, ink, params.max_stack_depth).map_err(|t| fatal(format!("{t:?}")))?;
        let mut imports =
            host::EvmImports::new(host, params, arbos, address, caller, value, calldata, is_static, depth, reentrant);
        let outcome = match instance.run(&mut imports, len) {
            Ok(outcome) => outcome,
            Err(Trap::Fatal(why)) => return Err(fatal(why)),
            Err(trap) => return Err(fatal(format!("{trap:?}"))),
        };
        (outcome, std::mem::take(&mut imports.outs), instance.ink_left(), imports.refund)
    };
    host.ext_mut().stylus_open_pages = open;

    // The outcome, and the return data's memory floor.
    let mut gas_left = ink_left / price;
    let (stop, data) = match outcome {
        Outcome::Success(_) => (InstrStop::Return, outs),
        Outcome::Revert(_) => (InstrStop::Revert, outs),
        Outcome::Failure => (InstrStop::Revert, Vec::new()),
        Outcome::OutOfInk => {
            interpreter.gas_mut().spend_all();
            return Ok(InstrStop::OutOfGas);
        }
        Outcome::OutOfStack => {
            interpreter.gas_mut().spend_all();
            return Ok(InstrStop::CallTooDeep);
        }
    };
    if arbos >= 31 && !data.is_empty() {
        let floor = memory_gas(data.len());
        if start_gas < floor {
            interpreter.gas_mut().spend_all();
            return Ok(InstrStop::OutOfGas);
        }
        gas_left = gas_left.min(start_gas - floor);
    }
    let gas = interpreter.gas_mut();
    gas.set_remaining(gas_left);
    if stop == InstrStop::Return && refund != 0 {
        gas.tracker_mut().record_refund(refund);
    }
    let memory = interpreter.memory_mut();
    memory.resize(0, data.len()).map_err(|_| fatal("output too large"))?;
    memory.set(0, &data);
    interpreter.set_output(0..data.len() as u32);
    Ok(stop)
}

pub mod activate;
pub mod compile;
pub mod runtime;
pub mod wavm;

/// The block's recently run programs (ArbOS 60 on): least recently used out, its capacity fixed at
/// the block's first insertion (the block cache size then, or 1 for 0). Reverts don't undo
/// insertions.
#[derive(Clone, Debug, Default)]
pub struct RecentPrograms {
    capacity: usize,
    order: std::collections::VecDeque<alloy_primitives::B256>,
}

impl RecentPrograms {
    /// Inserts `codehash`, whether it was there already (then it becomes the most recent).
    pub fn insert(&mut self, codehash: alloy_primitives::B256, block_cache_size: u16) -> bool {
        if self.capacity == 0 {
            self.capacity = usize::from(block_cache_size).max(1);
        }
        if let Some(i) = self.order.iter().position(|h| *h == codehash) {
            self.order.remove(i);
            self.order.push_back(codehash);
            return true;
        }
        if self.order.len() >= self.capacity {
            self.order.pop_front();
        }
        self.order.push_back(codehash);
        false
    }
}
pub mod host;
