//! `ArbWasm.activateProgram`: the program's WebAssembly read from its code, analyzed, instrumented
//! and hashed, its entry and module hash stored, its data fee paid.

use alloy_primitives::{Address, B256};
use alloy_sol_types::{SolCall, SolError};

use super::compile::{self, Reject};
use super::wavm;
use crate::arbos::programs::{ACTIVATION_FIXED_GAS, ProgramEntry, StylusParams, hours};
use crate::arbos::{ArbError, ArbosState, Res};
use crate::evm::precompiles::Call;
use crate::evm::precompiles::contracts::{ArbWasm, pay_data_fee};

/// Arbitrum One's largest code, which a fragment read's pre-check prices.
const MAX_CODE_SIZE: u64 = 24_576;

fn sol_error(error: impl SolError) -> ArbError {
    ArbError::Revert(error.abi_encode().into())
}

/// A plain error: the call reverts with no data, keeping the gas left.
fn plain(why: &str) -> ArbError {
    ArbError::State(why.to_owned())
}

fn consume_all(reject: Reject) -> ArbError {
    ArbError::ConsumeAll(reject.0)
}

/// Brotli with an output limit: at most `limit` bytes; dictionary 0 only, as every activation on
/// Arbitrum One has used (dictionary 1 isn't available to this implementation).
fn decompress(payload: &[u8], dictionary: u8, limit: usize) -> Res<Vec<u8>> {
    match dictionary {
        0 => crate::compress::brotli_decompress(payload, limit).map_err(|_| plain("decompression failed")),
        1 => Err(ArbError::Fatal(
            "an activation with Stylus's brotli dictionary (byte 1), which megarpc doesn't have".into(),
        )),
        _ => Err(plain("unknown dictionary")),
    }
}

/// The program's WebAssembly.
fn wasm_of(c: &mut Call<'_, '_>, program: Address, params: &StylusParams, arbos: u64) -> Res<Vec<u8>> {
    let code = c.ctx.host.code(program)?;
    if code.is_empty() {
        return Err(sol_error(ArbWasm::ProgramNotWasm {}));
    }
    let has = |prefix: &[u8]| code.len() > 3 && code.starts_with(prefix);
    if has(&[0xef, 0xf0, 0x00]) {
        return decompress(&code[4..], code[3], params.max_wasm_size as usize);
    }
    if arbos < 60 {
        return Err(plain("not a Stylus program"));
    }
    if has(&[0xef, 0xf0, 0x01]) {
        return Err(plain("a fragment can't be activated"));
    }
    if !has(&[0xef, 0xf0, 0x02]) {
        return Err(sol_error(ArbWasm::ProgramNotWasm {}));
    }
    // A root.
    if code.len() < 8 || !(code.len() - 8).is_multiple_of(20) {
        return Err(plain("a malformed root"));
    }
    let dictionary = code[3];
    let length = u32::from_be_bytes(code[4..8].try_into().expect("four bytes"));
    let fragments: Vec<Address> = code[8..].chunks(20).map(Address::from_slice).collect();
    if length > params.max_wasm_size || fragments.len() > usize::from(params.max_fragment_count) || fragments.is_empty()
    {
        return Err(plain("a root past its limits"));
    }
    let mut compressed = Vec::new();
    for fragment in fragments {
        let warm = c.ctx.host.is_warm(fragment)?;
        let access = if warm { 100 } else { 2_600 };
        if c.ctx.burner.gas_left.is_some_and(|left| left < access + 3 * MAX_CODE_SIZE.div_ceil(32)) {
            return Err(ArbError::ConsumeAll("a fragment read past the gas".into()));
        }
        let piece = c.ctx.host.code(fragment)?;
        if !warm {
            c.ctx.host.warm(fragment)?;
        }
        // A warm read is computation, a cold one and the copy storage reads; the charge is one, all
        // or nothing.
        let copy = 3 * (piece.len() as u64).div_ceil(32);
        if c.ctx.burner.gas_left.is_some_and(|left| left < access + copy) {
            c.burn(access + copy)?;
        }
        c.burn_as(if warm { crate::multigas::COMPUTATION } else { crate::multigas::STORAGE_ACCESS_READ }, access)?;
        c.burn_as(crate::multigas::STORAGE_ACCESS_READ, copy)?;
        if !(piece.len() > 3 && piece.starts_with(&[0xef, 0xf0, 0x01])) {
            return Err(plain("a root's fragment isn't one"));
        }
        compressed.extend_from_slice(&piece[3..]);
    }
    let wasm = decompress(&compressed, dictionary, length as usize)?;
    if wasm.len() != length as usize {
        return Err(plain("a root's length isn't its WebAssembly's"));
    }
    Ok(wasm)
}

/// Activates `program`, from the activation gas (the framework has charged opening the state and
/// the argument).
pub fn activate_program(c: &mut Call<'_, '_>, state: &ArbosState, program: Address) -> Res<Vec<u8>> {
    let programs = state.programs();
    let arbos = state.version;
    let now = c.env.timestamp;
    if arbos >= 59 {
        let gas = programs.activation_gas(&mut c.ctx, arbos)?;
        c.burn_as(crate::multigas::SINGLE_DIM, gas)?;
    }
    c.ctx.burner.burn(ACTIVATION_FIXED_GAS)?;
    let codehash: B256 = c.ctx.host.code_hash(program)?;
    if c.ctx.host.self_destructed(program)? {
        return Err(plain("the program self-destructed"));
    }
    let params = programs.params(&mut c.ctx, arbos)?;
    let old = programs.entry(&mut c.ctx, codehash)?;
    if old.version == params.version && old.activated_at != 0 && !old.expired(now, &params) {
        return Err(sol_error(ArbWasm::ProgramUpToDate {}));
    }
    let wasm = wasm_of(c, program, &params, arbos)?;

    // Analysis, its gas, then the outputs.
    let budget = u32::from(params.page_limit.saturating_sub(c.ctx.host.stylus_open_pages()));
    let module = compile::analyze(&wasm, params.version, arbos, budget).map_err(consume_all)?;
    for term in module.gas_terms(arbos) {
        if c.ctx.burner.burn(term).is_err() {
            return Err(ArbError::ConsumeAll("activation ran out of gas".into()));
        }
    }
    let (asm, init, cached) = module.costs(params.version).map_err(consume_all)?;
    let module_hash = wavm::module_hash(&module, codehash, params.version).map_err(consume_all)?;

    if old.cached {
        programs.module_hash(&mut c.ctx, codehash)?;
    }
    programs.set_module_hash(&mut c.ctx, codehash, module_hash)?;
    let asm_kb = asm.div_ceil(1_024);
    if asm_kb > (1 << 24) - 1 {
        return Err(ArbError::ConsumeAll("the asm estimate is too large".into()));
    }
    let fee = programs.data_pricer().update(&mut c.ctx, asm, now)?;
    let entry = ProgramEntry {
        version: params.version,
        init_cost: init,
        cached_init_cost: cached,
        footprint: module.footprint(),
        activated_at: hours(now),
        asm_kb,
        cached: old.cached,
    };
    programs.set_entry(&mut c.ctx, codehash, &entry)?;
    pay_data_fee(c, state, fee)?;
    c.emit(&ArbWasm::ProgramActivated {
        codehash,
        moduleHash: module_hash,
        program,
        dataFee: fee,
        version: params.version,
    })?;
    Ok(ArbWasm::activateProgramCall::abi_encode_returns(&ArbWasm::activateProgramReturn {
        version: params.version,
        dataFee: fee,
    }))
}
