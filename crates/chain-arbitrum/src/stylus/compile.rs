//! What activation derives from a program's WebAssembly, before its module hash: the acceptance
//! rules, the instrumentation and the costs.

use wasmparser::{
    BlockType, CompositeInnerType, ConstExpr, DataKind, ElementItems, ElementKind, ExternalKind, Operator, Parser,
    Payload, TypeRef, ValType, Validator, WasmFeatures,
};

/// Why a program doesn't activate. Every failure from the analysis on takes all the call's gas.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Reject(pub String);

fn reject<T>(why: impl Into<String>) -> Result<T, Reject> {
    Err(Reject(why.into()))
}

/// Value type codes.
pub const I32: u8 = 0;
pub const I64: u8 = 1;
pub const F32: u8 = 2;
pub const F64: u8 = 3;

fn code_of(ty: ValType) -> Result<u8, Reject> {
    match ty {
        ValType::I32 => Ok(I32),
        ValType::I64 => Ok(I64),
        ValType::F32 => Ok(F32),
        ValType::F64 => Ok(F64),
        other => reject(format!("value type {other:?}")),
    }
}

/// A function type: parameter and result type codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuncType {
    pub params: Vec<u8>,
    pub results: Vec<u8>,
}

impl FuncType {
    fn new(params: &[u8], results: &[u8]) -> Self {
        Self { params: params.to_vec(), results: results.to_vec() }
    }
}

/// The host functions a program may import, in order: name, parameters, results.
pub const HOST_FUNCTIONS: [(&str, &[u8], &[u8]); 42] = [
    ("read_args", &[I32], &[]),
    ("write_result", &[I32, I32], &[]),
    ("exit_early", &[I32], &[]),
    ("storage_load_bytes32", &[I32, I32], &[]),
    ("storage_cache_bytes32", &[I32, I32], &[]),
    ("storage_flush_cache", &[I32], &[]),
    ("transient_load_bytes32", &[I32, I32], &[]),
    ("transient_store_bytes32", &[I32, I32], &[]),
    ("call_contract", &[I32, I32, I32, I32, I64, I32], &[I32]),
    ("delegate_call_contract", &[I32, I32, I32, I64, I32], &[I32]),
    ("static_call_contract", &[I32, I32, I32, I64, I32], &[I32]),
    ("create1", &[I32, I32, I32, I32, I32], &[]),
    ("create2", &[I32, I32, I32, I32, I32, I32], &[]),
    ("read_return_data", &[I32, I32, I32], &[I32]),
    ("return_data_size", &[], &[I32]),
    ("emit_log", &[I32, I32, I32], &[]),
    ("account_balance", &[I32, I32], &[]),
    ("account_code", &[I32, I32, I32, I32], &[I32]),
    ("account_code_size", &[I32], &[I32]),
    ("account_codehash", &[I32, I32], &[]),
    ("evm_gas_left", &[], &[I64]),
    ("evm_ink_left", &[], &[I64]),
    ("block_basefee", &[I32], &[]),
    ("chainid", &[], &[I64]),
    ("block_coinbase", &[I32], &[]),
    ("block_gas_limit", &[], &[I64]),
    ("block_number", &[], &[I64]),
    ("block_timestamp", &[], &[I64]),
    ("contract_address", &[I32], &[]),
    ("math_div", &[I32, I32], &[]),
    ("math_mod", &[I32, I32], &[]),
    ("math_pow", &[I32, I32], &[]),
    ("math_add_mod", &[I32, I32, I32], &[]),
    ("math_mul_mod", &[I32, I32, I32], &[]),
    ("msg_reentrant", &[], &[I32]),
    ("msg_sender", &[I32], &[]),
    ("msg_value", &[I32], &[]),
    ("native_keccak256", &[I32, I32, I32], &[]),
    ("tx_gas_price", &[I32], &[]),
    ("tx_ink_price", &[], &[I32]),
    ("tx_origin", &[I32], &[]),
    ("pay_for_memory_grow", &[I32], &[]),
];

/// A block type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bt {
    Empty,
    Value(u8),
    Type(u32),
}

/// An operator, as analysis keeps it (the original's and those instrumentation adds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Unreachable,
    Nop,
    Block(Bt),
    Loop(Bt),
    If(Bt),
    Else,
    End,
    Br(u32),
    BrIf(u32),
    BrTable(Vec<u32>, u32),
    Return,
    Call(u32),
    CallIndirect {
        ty: u32,
        table: u32,
    },
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    /// Its WebAssembly opcode (0x28–0x35) and offset.
    Load(u8, u64),
    /// Its WebAssembly opcode (0x36–0x3E) and offset.
    Store(u8, u64),
    MemorySize,
    MemoryGrow,
    I32Const(i32),
    I64Const(i64),
    F32Const(u32),
    F64Const(u64),
    /// An operator without immediates, by its WebAssembly opcode (0x45–0xC4), or 0xFC00 plus
    /// the sub-opcode for `trunc_sat` (0–7).
    Numeric(u16),
    MemoryCopy,
    MemoryFill,
}

// Numeric opcodes instrumentation uses.
const I32_EQZ: u16 = 0x45;
const I32_LE_U: u16 = 0x4D;
const I64_LT_U: u16 = 0x54;
const I32_ADD: u16 = 0x6A;
const I32_SUB: u16 = 0x6B;
const I64_SUB: u16 = 0x7D;
const I64_MUL: u16 = 0x7E;
const I64_EXTEND_I32_U: u16 = 0xAD;

/// What a numeric operator does to the operand stack: removes one (binary operators and comparisons
/// other than `eqz`), or nothing.
fn numeric_is_binary(op: u16) -> bool {
    matches!(op, 0x46..=0x4F | 0x51..=0x5A | 0x5B..=0x66 | 0x6A..=0x78 | 0x7C..=0x8A | 0x92..=0x98 | 0xA0..=0xA6)
}

/// Whether a numeric operator is a float one the module build refuses: all but the
/// reinterpretations.
pub fn numeric_is_refused_float(op: u16) -> bool {
    matches!(op, 0x5B..=0x66 | 0x8B..=0xA6 | 0xA8..=0xAB | 0xAE..=0xBB) || op >= 0xFC00
}

/// An operator's ink; `call_indirect`'s needs its type's parameter count.
fn price(op: &Op, types: &[FuncType]) -> u64 {
    match op {
        Op::Unreachable | Op::Return | Op::Nop | Op::I32Const(_) | Op::I64Const(_) => 1,
        Op::Block(_) | Op::Loop(_) | Op::Else | Op::End => 1,
        Op::Drop => 9,
        Op::Br(_) | Op::BrIf(_) | Op::If(_) => 765,
        Op::Select => 1_250,
        Op::Call(_) => 3_800,
        Op::LocalGet(_) | Op::LocalTee(_) => 75,
        Op::LocalSet(_) => 210,
        Op::GlobalGet(_) => 225,
        Op::GlobalSet(_) => 575,
        Op::Load(code, _) => match code {
            0x28 | 0x2C..=0x2F => 670,
            0x29 | 0x30..=0x35 => 680,
            _ => u64::MAX,
        },
        Op::Store(code, _) => match code {
            0x36 | 0x3A | 0x3B => 825,
            0x37 | 0x3C..=0x3E => 950,
            _ => u64::MAX,
        },
        Op::MemorySize => 3_000,
        Op::MemoryGrow => 8_050,
        Op::MemoryCopy | Op::MemoryFill => 950,
        Op::BrTable(targets, _) => 2_400 + 325 * targets.len() as u64,
        Op::CallIndirect { ty, .. } => 13_610 + 650 * types.get(*ty as usize).map_or(0, |t| t.params.len() as u64),
        Op::F32Const(_) | Op::F64Const(_) => u64::MAX,
        Op::Numeric(n) => match n {
            0x45..=0x4F => 170,
            0x50..=0x5A => 225,
            0x67 | 0x68 | 0x79 | 0x7A => 210,
            0x6A | 0x6B => 70,
            0x6C | 0x7E => 160,
            0x6D..=0x70 => 1_120,
            0x71..=0x78 => 70,
            0x7C | 0x7D => 100,
            0x7F..=0x82 => 1_270,
            0x83..=0x8A => 100,
            0x69 => 2_650,
            0x7B => 6_000,
            0xA7 | 0xAC | 0xAD | 0xC0..=0xC4 => 100,
            _ => u64::MAX,
        },
    }
}

/// A global's initial value: its type code and bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalInit {
    pub ty: u8,
    pub bits: u64,
}

/// A defined function, instrumented.
#[derive(Clone, Debug)]
pub struct Function {
    pub type_index: u32,
    /// The declared locals' types, one entry each.
    pub locals: Vec<u8>,
    pub ops: Vec<Op>,
}

/// An analyzed, instrumented module and what its outputs are computed from.
#[derive(Clone, Debug)]
pub struct Module {
    pub types: Vec<FuncType>,
    /// Each import's host function number and type index.
    pub imports: Vec<(usize, u32)>,
    /// Each defined function's type index.
    pub defined_types: Vec<u32>,
    pub functions: Vec<Function>,
    /// The declared globals, then the four instrumentation adds.
    pub globals: Vec<GlobalInit>,
    pub memory_min: u32,
    pub memory_max: u32,
    pub tables: Vec<u64>,
    /// Active data segments in order: offset and bytes.
    pub data: Vec<(u32, Vec<u8>)>,
    /// Active element segments in order: table, offset and function indices.
    pub elements: Vec<(u32, u32, Vec<u32>)>,
    pub entrypoint: u32,
    // Cost inputs.
    pub wasm_len: u64,
    pub type_len: u64,
    pub data_len: u64,
    pub data_payload_len: u64,
    pub element_len: u64,
    pub ops_total: u64,
}

/// Indices of the globals instrumentation adds, from the declared count.
#[derive(Clone, Copy, Debug)]
pub struct Instrumentation {
    pub ink: u32,
    pub status: u32,
    pub scratch: u32,
    pub depth: u32,
}

impl Module {
    pub fn instrumentation(&self) -> Instrumentation {
        let g = (self.globals.len() - 4) as u32;
        Instrumentation { ink: g, status: g + 1, scratch: g + 2, depth: g + 3 }
    }

    /// The type of function `index` in the module's index space (imports, then defined).
    pub fn function_type(&self, index: u32) -> Option<&FuncType> {
        let index = index as usize;
        let ty = match self.imports.get(index) {
            Some((_, ty)) => *ty,
            None => *self.defined_types.get(index - self.imports.len())?,
        };
        self.types.get(ty as usize)
    }

    /// The memory footprint.
    pub fn footprint(&self) -> u16 {
        self.memory_min as u16
    }

    /// The asm estimate, init cost and cached init cost.
    pub fn costs(&self, stylus_version: u16) -> Result<(u32, u16, u16), Reject> {
        let t = |x: u64, a: u64, b: u64| x.saturating_mul(a) / b;
        let funcs = self.functions.len() as u64;
        let globals = self.globals.len() as u64;
        let asm = 512_000u64
            .saturating_add(t(funcs, 996_829, 1_000))
            .saturating_add(t(self.type_len, 11_416, 1_000))
            .saturating_add(t(self.wasm_len, 62_628, 10_000));
        let cached = t(funcs, 13_420, 100_000)
            .saturating_add(t(self.type_len, 89, 100_000))
            .saturating_add(t(self.wasm_len, 122, 100_000))
            .saturating_add(t(globals, 1_628, 1_000))
            .saturating_add(t(self.data_len, 75_244, 100_000))
            .saturating_add(u64::from(self.memory_min) * 5);
        let init = (if stylus_version == 1 { cached } else { 0 })
            .saturating_add(t(funcs, 8_252, 1_000))
            .saturating_add(t(self.type_len, 1_059, 1_000))
            .saturating_add(t(self.wasm_len, 1_286, 10_000));
        let asm = u32::try_from(asm).map_err(|_| Reject("the asm estimate overflows".into()))?;
        let init = u16::try_from(init).map_err(|_| Reject("the init cost overflows".into()))?;
        let cached = u16::try_from(cached).map_err(|_| Reject("the cached init cost overflows".into()))?;
        Ok((asm, init, cached))
    }

    /// The analysis-phase gas terms, in charging order: each is 28 × its estimate.
    pub fn gas_terms(&self, arbos: u64) -> [u64; 6] {
        let t = |x: u64, a: u64, b: u64| x.saturating_mul(a) / b;
        [
            if arbos >= 32 { t(self.wasm_len, 31_733, 100_000) } else { 0 },
            t(self.functions.len() as u64, 17_263, 100_000),
            t(self.data_payload_len, 17_376, 100_000),
            t(self.element_len, 17_376, 100_000),
            u64::from(self.memory_min) * 2_217,
            t(self.ops_total, 535, 1_000),
        ]
        .map(|u| u.saturating_mul(28))
    }
}

/// The validator's features: the MVP with floats, mutable globals, saturating conversions, sign
/// extension, bulk memory, and multi-value below Stylus 3.
fn features(stylus_version: u16) -> WasmFeatures {
    let mut f = WasmFeatures::FLOATS
        | WasmFeatures::GC_TYPES
        | WasmFeatures::MUTABLE_GLOBAL
        | WasmFeatures::SATURATING_FLOAT_TO_INT
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::BULK_MEMORY;
    if stylus_version < 3 {
        f |= WasmFeatures::MULTI_VALUE;
    }
    f
}

/// One constant: `<const>; end`.
fn const_value(expr: &ConstExpr<'_>) -> Result<GlobalInit, Reject> {
    let mut reader = expr.get_operators_reader();
    let first = reader.read().map_err(|e| Reject(e.to_string()))?;
    let value = match first {
        Operator::I32Const { value } => GlobalInit { ty: I32, bits: u64::from(value as u32) },
        Operator::I64Const { value } => GlobalInit { ty: I64, bits: value as u64 },
        Operator::F32Const { value } => GlobalInit { ty: F32, bits: u64::from(value.bits()) },
        Operator::F64Const { value } => GlobalInit { ty: F64, bits: value.bits() },
        other => return reject(format!("a global initialized by {other:?}")),
    };
    match reader.read() {
        Ok(Operator::End) if reader.eof() => Ok(value),
        _ => reject("a constant expression longer than one constant"),
    }
}

/// An offset: exactly `i32.const k; end`, `k` read as signed.
fn offset_value(expr: &ConstExpr<'_>) -> Result<i32, Reject> {
    let mut reader = expr.get_operators_reader();
    match (reader.read(), reader.read()) {
        (Ok(Operator::I32Const { value }), Ok(Operator::End)) if reader.eof() => Ok(value),
        _ => reject("an offset that isn't one i32.const"),
    }
}

/// `name` sections: decoded as the rules say, any failure rejecting; the last module name seen.
fn check_name_section(body: &[u8], module_name: &mut Option<Vec<u8>>) -> Result<(), Reject> {
    fn leb(data: &[u8], at: &mut usize) -> Result<u32, Reject> {
        let mut result = 0u64;
        for i in 0..5 {
            let byte = *data.get(*at).ok_or(Reject("a name section ends inside a LEB128".into()))?;
            *at += 1;
            result |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return u32::try_from(result).map_err(|_| Reject("a LEB128 past 32 bits".into()));
            }
        }
        reject("a LEB128 longer than five bytes")
    }
    fn string(data: &[u8], at: &mut usize, limit: Option<u32>) -> Result<Vec<u8>, Reject> {
        let len = leb(data, at)?;
        if limit.is_some_and(|l| len > l) {
            return reject("a name too long");
        }
        let end = at
            .checked_add(len as usize)
            .filter(|e| *e <= data.len())
            .ok_or(Reject("a name past its section".into()))?;
        let s = &data[*at..end];
        std::str::from_utf8(s).map_err(|_| Reject("a name that isn't UTF-8".into()))?;
        *at = end;
        Ok(s.to_vec())
    }
    let mut at = 0;
    while at < body.len() {
        let id = body[at];
        at += 1;
        if id >= 0x80 {
            return reject("a name subsection id past 0x7f");
        }
        let size = leb(body, &mut at)? as usize;
        let end = at
            .checked_add(size)
            .filter(|e| *e <= body.len())
            .ok_or(Reject("a name subsection past its section".into()))?;
        let sub = &body[at..end];
        let mut i = 0;
        match id {
            0 => {
                *module_name = Some(string(sub, &mut i, Some(100_000))?);
                if i != sub.len() {
                    return reject("bytes after the module name");
                }
            }
            1 => {
                let count = leb(sub, &mut i)?;
                for _ in 0..count {
                    leb(sub, &mut i)?;
                    string(sub, &mut i, None)?;
                }
                if i != sub.len() {
                    return reject("bytes after the function names");
                }
            }
            2..=11 => {
                leb(sub, &mut i)?;
            }
            _ => {}
        }
        at = end;
    }
    Ok(())
}

/// Validates and analyzes `wasm` and instruments it. `page_budget` is the page limit less the
/// transaction's open pages.
pub fn analyze(wasm: &[u8], stylus_version: u16, arbos: u64, page_budget: u32) -> Result<Module, Reject> {
    Validator::new_with_features(features(stylus_version))
        .validate_all(wasm)
        .map_err(|e| Reject(format!("invalid WebAssembly: {e}")))?;

    let mut types: Vec<FuncType> = Vec::new();
    let mut imports: Vec<(usize, u32)> = Vec::new();
    let mut import_names: Vec<(String, u32)> = Vec::new();
    let mut function_types: Vec<u32> = Vec::new();
    let mut tables: Vec<u64> = Vec::new();
    let mut memories: Vec<(u64, Option<u64>)> = Vec::new();
    let mut globals: Vec<GlobalInit> = Vec::new();
    let mut exports: Vec<(String, ExternalKind, u32)> = Vec::new();
    let mut data: Vec<(u32, Vec<u8>)> = Vec::new();
    let (mut data_count, mut element_count) = (0usize, 0usize);
    let (mut data_len, mut data_payload_len, mut element_len) = (0u64, 0u64, 0u64);
    let mut active_elements: Vec<(u32, i32, u64)> = Vec::new();
    let mut elements: Vec<(u32, u32, Vec<u32>)> = Vec::new();
    let mut active_data: Vec<i32> = Vec::new();
    let mut bodies = Vec::new();
    let mut module_name: Option<Vec<u8>> = None;

    for payload in Parser::new(0).parse_all(wasm) {
        let payload = payload.map_err(|e| Reject(e.to_string()))?;
        match payload {
            Payload::Version { num, .. } if num != 1 => return reject("not WebAssembly version 1"),
            Payload::TypeSection(reader) => {
                for group in reader {
                    for sub in group.map_err(|e| Reject(e.to_string()))?.into_types() {
                        let CompositeInnerType::Func(f) = &sub.composite_type.inner else {
                            return reject("a type that isn't a function type");
                        };
                        let params = f.params().iter().map(|t| code_of(*t)).collect::<Result<Vec<_>, _>>()?;
                        let results = f.results().iter().map(|t| code_of(*t)).collect::<Result<Vec<_>, _>>()?;
                        types.push(FuncType { params, results });
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for import in reader {
                    let import = import.map_err(|e| Reject(e.to_string()))?;
                    let TypeRef::Func(ty) = import.ty else { return reject("an import that isn't a function") };
                    if import.module != "vm_hooks" || import.name.starts_with("stylus") {
                        return reject(format!("import {}.{}", import.module, import.name));
                    }
                    let Some(host) = HOST_FUNCTIONS.iter().position(|(name, _, _)| *name == import.name) else {
                        return reject(format!("unknown import {}", import.name));
                    };
                    let (_, params, results) = HOST_FUNCTIONS[host];
                    if types.get(ty as usize) != Some(&FuncType::new(params, results)) {
                        return reject(format!("import {} with the wrong signature", import.name));
                    }
                    if let Some((_, other)) = import_names.iter().find(|(n, _)| n == import.name)
                        && *other != ty
                    {
                        return reject(format!("import {} twice with other types", import.name));
                    }
                    import_names.push((import.name.to_owned(), ty));
                    imports.push((host, ty));
                }
            }
            Payload::FunctionSection(reader) => {
                for ty in reader {
                    function_types.push(ty.map_err(|e| Reject(e.to_string()))?);
                }
            }
            Payload::TableSection(reader) => {
                for table in reader {
                    let table = table.map_err(|e| Reject(e.to_string()))?;
                    if table.ty.element_type != wasmparser::RefType::FUNCREF {
                        return reject("a table that isn't funcref");
                    }
                    tables.push(table.ty.initial);
                }
            }
            Payload::MemorySection(reader) => {
                for memory in reader {
                    let memory = memory.map_err(|e| Reject(e.to_string()))?;
                    memories.push((memory.initial, memory.maximum));
                }
            }
            Payload::GlobalSection(reader) => {
                for global in reader {
                    globals.push(const_value(&global.map_err(|e| Reject(e.to_string()))?.init_expr)?);
                }
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    let export = export.map_err(|e| Reject(e.to_string()))?;
                    exports.push((export.name.to_owned(), export.kind, export.index));
                }
            }
            Payload::StartSection { .. } => return reject("a start function"),
            Payload::ElementSection(reader) => {
                for element in reader {
                    let element = element.map_err(|e| Reject(e.to_string()))?;
                    element_count += 1;
                    element_len += (element.range.end - element.range.start) as u64;
                    let items = match &element.items {
                        ElementItems::Functions(items) => items
                            .clone()
                            .into_iter()
                            .collect::<Result<Vec<u32>, _>>()
                            .map_err(|e| Reject(e.to_string()))?,
                        ElementItems::Expressions(..) => return reject("element items that are expressions"),
                    };
                    if let ElementKind::Active { table_index, offset_expr } = &element.kind {
                        let (table, k) = (table_index.unwrap_or(0), offset_value(offset_expr)?);
                        active_elements.push((table, k, items.len() as u64));
                        elements.push((table, k.max(0) as u32, items));
                    }
                }
            }
            Payload::DataCountSection { .. } => return reject("a data count section"),
            Payload::DataSection(reader) => {
                for segment in reader {
                    let segment = segment.map_err(|e| Reject(e.to_string()))?;
                    data_count += 1;
                    data_len += (segment.range.end - segment.range.start) as u64;
                    data_payload_len += segment.data.len() as u64;
                    if let DataKind::Active { memory_index, offset_expr } = &segment.kind {
                        if *memory_index != 0 {
                            return reject("data for another memory");
                        }
                        let k = offset_value(offset_expr)?;
                        active_data.push(k);
                        data.push((k.max(0) as u32, segment.data.to_vec()));
                    }
                }
            }
            Payload::CodeSectionEntry(body) => bodies.push(body),
            Payload::CustomSection(reader) if reader.name() == "name" => {
                check_name_section(reader.data(), &mut module_name)?
            }
            _ => {}
        }
    }

    // Exports.
    for (name, _, _) in &exports {
        let last = name.rsplit("__").next().unwrap_or(name);
        if last.starts_with("stylus") {
            return reject(format!("export {name}"));
        }
        if import_names.iter().any(|(import, _)| import == last) {
            return reject(format!("export {name} shadows an import"));
        }
    }
    let entrypoint = match exports.iter().find(|(n, k, _)| n == "user_entrypoint" && *k == ExternalKind::Func) {
        Some((_, _, index)) => *index,
        None => return reject("no user_entrypoint"),
    };

    // Memory.
    let [(min, max)] = memories[..] else { return reject("not exactly one memory") };
    if !exports.iter().any(|(n, k, i)| n == "memory" && *k == ExternalKind::Memory && *i == 0) {
        return reject("the memory isn't exported as memory");
    }
    if min > 128 {
        return reject("more than 128 initial pages");
    }
    let max = max.unwrap_or(65_534).min(65_534);
    if max < min {
        return reject("the memory's maximum is below its minimum");
    }
    let grow_payment = if max != min {
        let index = import_names.iter().position(|(n, _)| n == "pay_for_memory_grow");
        Some(index.ok_or(Reject("growable memory without pay_for_memory_grow".into()))? as u32)
    } else {
        None
    };
    if min > u64::from(page_budget) {
        return reject("more initial pages than the transaction has left");
    }
    let memory_min = min as u32;

    // Segments.
    for (table, k, count) in active_elements {
        let size = *tables.get(table as usize).ok_or(Reject("elements for a missing table".into()))?;
        if k < 0 || (k as u64).saturating_add(count) > size {
            return reject("elements outside their table");
        }
    }
    for (k, (_, bytes)) in active_data.iter().zip(&data) {
        if *k < 0 || (*k as u64) + bytes.len() as u64 > u64::from(memory_min) * 65_536 {
            return reject("data outside the memory");
        }
    }

    // Count limits.
    if function_types.len() > 4_096
        || globals.len() + 4 > 32_768
        || data_count > 128
        || element_count > 128
        || tables.iter().sum::<u64>() > 4_096
        || element_len > 4_096
        || module_name.as_ref().is_some_and(|n| n.len() > 512)
        || (arbos >= 32 && imports.len() > 513)
    {
        return reject("a count limit");
    }

    let mut module = Module {
        types,
        imports,
        defined_types: function_types.clone(),
        functions: Vec::new(),
        globals,
        memory_min,
        memory_max: max as u32,
        tables,
        data,
        elements,
        entrypoint,
        wasm_len: wasm.len() as u64,
        type_len: 0,
        data_len: data_len + element_len,
        data_payload_len,
        element_len,
        ops_total: 0,
    };
    let declared_globals = module.globals.len() as u32;
    module.globals.extend([
        GlobalInit { ty: I64, bits: 0 },
        GlobalInit { ty: I32, bits: 0 },
        GlobalInit { ty: I32, bits: 0 },
        GlobalInit { ty: I32, bits: 0 },
    ]);
    let ix = Instrumentation {
        ink: declared_globals,
        status: declared_globals + 1,
        scratch: declared_globals + 2,
        depth: declared_globals + 3,
    };

    // The entrypoint's type.
    let entry_type = {
        let ty = match module.imports.get(entrypoint as usize) {
            Some((_, ty)) => *ty,
            None => {
                *function_types.get(entrypoint as usize - module.imports.len()).ok_or(Reject("no entrypoint".into()))?
            }
        };
        &module.types[ty as usize]
    };
    if *entry_type != FuncType::new(&[I32], &[I32]) {
        return reject("user_entrypoint isn't (i32) -> (i32)");
    }

    for (body, &type_index) in bodies.into_iter().zip(&function_types) {
        let mut locals = Vec::new();
        for local in body.get_locals_reader().map_err(|e| Reject(e.to_string()))? {
            let (count, ty) = local.map_err(|e| Reject(e.to_string()))?;
            if locals.len() + count as usize > 348 {
                return reject("more than 348 locals");
            }
            locals.extend(std::iter::repeat_n(code_of(ty)?, count as usize));
        }
        let ops = read_ops(wasm, &body)?;
        let ty = &module.types[type_index as usize];
        module.type_len += (ty.params.len() + ty.results.len()) as u64;
        let ops = instrument(&module, &ix, ops, locals.len(), grow_payment)?;
        if ops.len() > 65_536 {
            return reject("more than 65,536 operators in a function");
        }
        module.ops_total += ops.len() as u64;
        module.functions.push(Function { type_index, locals, ops });
    }
    Ok(module)
}

fn block_type(bt: BlockType) -> Result<Bt, Reject> {
    Ok(match bt {
        BlockType::Empty => Bt::Empty,
        BlockType::Type(t) => Bt::Value(code_of(t)?),
        BlockType::FuncType(i) => Bt::Type(i),
    })
}

/// A body's operators: the numeric ones by their opcode bytes.
fn read_ops(wasm: &[u8], body: &wasmparser::FunctionBody<'_>) -> Result<Vec<Op>, Reject> {
    let mut reader = body.get_operators_reader().map_err(|e| Reject(e.to_string()))?;
    let mut ops = Vec::new();
    while !reader.eof() {
        let (op, offset) = reader.read_with_offset().map_err(|e| Reject(e.to_string()))?;
        ops.push(match op {
            Operator::Unreachable => Op::Unreachable,
            Operator::Nop => Op::Nop,
            Operator::Block { blockty } => Op::Block(block_type(blockty)?),
            Operator::Loop { blockty } => Op::Loop(block_type(blockty)?),
            Operator::If { blockty } => Op::If(block_type(blockty)?),
            Operator::Else => Op::Else,
            Operator::End => Op::End,
            Operator::Br { relative_depth } => Op::Br(relative_depth),
            Operator::BrIf { relative_depth } => Op::BrIf(relative_depth),
            Operator::BrTable { targets } => {
                let list = targets.targets().collect::<Result<Vec<_>, _>>().map_err(|e| Reject(e.to_string()))?;
                Op::BrTable(list, targets.default())
            }
            Operator::Return => Op::Return,
            Operator::Call { function_index } => Op::Call(function_index),
            Operator::CallIndirect { type_index, table_index } => {
                Op::CallIndirect { ty: type_index, table: table_index }
            }
            Operator::Drop => Op::Drop,
            Operator::Select => Op::Select,
            Operator::LocalGet { local_index } => Op::LocalGet(local_index),
            Operator::LocalSet { local_index } => Op::LocalSet(local_index),
            Operator::LocalTee { local_index } => Op::LocalTee(local_index),
            Operator::GlobalGet { global_index } => Op::GlobalGet(global_index),
            Operator::GlobalSet { global_index } => Op::GlobalSet(global_index),
            Operator::MemorySize { mem: 0 } => Op::MemorySize,
            Operator::MemoryGrow { mem: 0 } => Op::MemoryGrow,
            Operator::I32Const { value } => Op::I32Const(value),
            Operator::I64Const { value } => Op::I64Const(value),
            Operator::F32Const { value } => Op::F32Const(value.bits()),
            Operator::F64Const { value } => Op::F64Const(value.bits()),
            Operator::MemoryCopy { dst_mem: 0, src_mem: 0 } => Op::MemoryCopy,
            Operator::MemoryFill { mem: 0 } => Op::MemoryFill,
            _ => {
                let byte = *wasm.get(offset).ok_or(Reject("an operator past the code".into()))?;
                match byte {
                    0x28..=0x3E => {
                        let memarg = memarg_of(&op).ok_or(Reject("a memory operator without its argument".into()))?;
                        if memarg.memory != 0 {
                            return reject("another memory");
                        }
                        if byte <= 0x35 { Op::Load(byte, memarg.offset) } else { Op::Store(byte, memarg.offset) }
                    }
                    0x45..=0xC4 => Op::Numeric(u16::from(byte)),
                    0xFC => {
                        let sub = wasm.get(offset + 1).copied().unwrap_or(0xff);
                        if sub <= 7 {
                            Op::Numeric(0xFC00 | u16::from(sub))
                        } else {
                            return reject(format!("operator {op:?}"));
                        }
                    }
                    _ => return reject(format!("operator {op:?}")),
                }
            }
        });
    }
    Ok(ops)
}

fn memarg_of(op: &Operator<'_>) -> Option<wasmparser::MemArg> {
    use Operator::*;
    Some(match op {
        I32Load { memarg }
        | I64Load { memarg }
        | F32Load { memarg }
        | F64Load { memarg }
        | I32Load8S { memarg }
        | I32Load8U { memarg }
        | I32Load16S { memarg }
        | I32Load16U { memarg }
        | I64Load8S { memarg }
        | I64Load8U { memarg }
        | I64Load16S { memarg }
        | I64Load16U { memarg }
        | I64Load32S { memarg }
        | I64Load32U { memarg }
        | I32Store { memarg }
        | I64Store { memarg }
        | F32Store { memarg }
        | F64Store { memarg }
        | I32Store8 { memarg }
        | I32Store16 { memarg }
        | I64Store8 { memarg }
        | I64Store16 { memarg }
        | I64Store32 { memarg } => *memarg,
        _ => return None,
    })
}

/// The four passes.
fn instrument(
    module: &Module,
    ix: &Instrumentation,
    ops: Vec<Op>,
    locals: usize,
    grow_payment: Option<u32>,
) -> Result<Vec<Op>, Reject> {
    let ops = meter_ink(&module.types, ix, ops);
    let ops = meter_bulk_memory(ix, ops);
    let ops = guard_depth(module, ix, ops, locals)?;
    Ok(match grow_payment {
        Some(p) => pay_for_growth(ix, ops, p),
        None => ops,
    })
}

/// The ink-metering pass.
fn meter_ink(types: &[FuncType], ix: &Instrumentation, ops: Vec<Op>) -> Vec<Op> {
    let mut out = Vec::with_capacity(ops.len() * 2);
    let mut block: Vec<Op> = Vec::new();
    let flush = |block: &mut Vec<Op>, out: &mut Vec<Op>| {
        let cost = block.iter().fold(2_450u64, |acc, op| acc.saturating_add(price(op, types)));
        let cost = cost as i64;
        out.extend([
            Op::GlobalGet(ix.ink),
            Op::I64Const(cost),
            Op::Numeric(I64_LT_U),
            Op::If(Bt::Empty),
            Op::I32Const(1),
            Op::GlobalSet(ix.status),
            Op::Unreachable,
            Op::End,
            Op::GlobalGet(ix.ink),
            Op::I64Const(cost),
            Op::Numeric(I64_SUB),
            Op::GlobalSet(ix.ink),
        ]);
        out.append(block);
    };
    for op in ops {
        let ends = matches!(
            op,
            Op::End
                | Op::Else
                | Op::Return
                | Op::Loop(_)
                | Op::Br(_)
                | Op::BrIf(_)
                | Op::BrTable(..)
                | Op::If(_)
                | Op::Call(_)
                | Op::CallIndirect { .. }
        );
        block.push(op);
        if ends {
            flush(&mut block, &mut out);
        }
    }
    if !block.is_empty() {
        flush(&mut block, &mut out);
    }
    out
}

/// The bulk-memory metering pass.
fn meter_bulk_memory(ix: &Instrumentation, ops: Vec<Op>) -> Vec<Op> {
    let mut out = Vec::with_capacity(ops.len());
    for op in ops {
        if matches!(op, Op::MemoryCopy | Op::MemoryFill) {
            out.extend([
                Op::GlobalSet(ix.scratch),
                Op::GlobalGet(ix.ink),
                Op::GlobalGet(ix.ink),
                Op::GlobalGet(ix.scratch),
                Op::Numeric(I64_EXTEND_I32_U),
                Op::I64Const(100),
                Op::Numeric(I64_MUL),
                Op::Numeric(I64_SUB),
                Op::GlobalSet(ix.ink),
                Op::GlobalGet(ix.ink),
                Op::Numeric(I64_LT_U),
                Op::If(Bt::Empty),
                Op::I32Const(1),
                Op::GlobalSet(ix.status),
                Op::Unreachable,
                Op::End,
                Op::GlobalGet(ix.scratch),
            ]);
        }
        out.push(op);
    }
    out
}

/// The stack-depth guard pass.
fn guard_depth(module: &Module, ix: &Instrumentation, ops: Vec<Op>, locals: usize) -> Result<Vec<Op>, Reject> {
    let types = &module.types;
    let (mut h, mut worst) = (0u64, 0u64);
    let mut saved: Vec<u64> = vec![0];
    let push = |h: &mut u64, worst: &mut u64, n: u64| {
        *h += n;
        *worst = (*worst).max(*h);
    };
    let pop = |h: &mut u64, n: u64| *h = h.saturating_sub(n);
    let block_effect = |h: &mut u64, worst: &mut u64, bt: &Bt| -> Result<(), Reject> {
        match bt {
            Bt::Empty => {}
            Bt::Value(_) => push(h, worst, 1),
            Bt::Type(t) => {
                let ty = types.get(*t as usize).ok_or(Reject("a block of a missing type".into()))?;
                push(h, worst, ty.results.len() as u64);
                pop(h, ty.params.len() as u64);
            }
        }
        Ok(())
    };
    for op in &ops {
        match op {
            Op::Block(bt) | Op::Loop(bt) => {
                block_effect(&mut h, &mut worst, bt)?;
                saved.push(h);
            }
            Op::If(bt) => {
                pop(&mut h, 1);
                block_effect(&mut h, &mut worst, bt)?;
                saved.push(h);
            }
            Op::Else => h = *saved.last().ok_or(Reject("else outside a block".into()))?,
            Op::End => h = saved.pop().ok_or(Reject("end outside a block".into()))?,
            Op::Call(f) => {
                let ty = module.function_type(*f).ok_or(Reject("a call to a missing function".into()))?;
                push(&mut h, &mut worst, ty.results.len() as u64);
                pop(&mut h, ty.params.len() as u64);
            }
            Op::CallIndirect { ty, .. } => {
                let ty = types.get(*ty as usize).ok_or(Reject("an indirect call of a missing type".into()))?;
                push(&mut h, &mut worst, ty.results.len() as u64);
                pop(&mut h, ty.params.len() as u64);
                pop(&mut h, 1);
            }
            Op::MemoryFill | Op::MemoryCopy => pop(&mut h, 3),
            Op::LocalGet(_)
            | Op::GlobalGet(_)
            | Op::MemorySize
            | Op::I32Const(_)
            | Op::I64Const(_)
            | Op::F32Const(_)
            | Op::F64Const(_) => push(&mut h, &mut worst, 1),
            Op::Drop | Op::BrIf(_) | Op::BrTable(..) | Op::LocalSet(_) | Op::GlobalSet(_) => pop(&mut h, 1),
            Op::Numeric(n) if numeric_is_binary(*n) => pop(&mut h, 1),
            Op::Select | Op::Store(..) => pop(&mut h, 2),
            Op::Nop
            | Op::Unreachable
            | Op::Br(_)
            | Op::Return
            | Op::LocalTee(_)
            | Op::MemoryGrow
            | Op::Load(..)
            | Op::Numeric(_) => {}
        }
    }
    let frame = worst + locals as u64 + 4;
    if worst > 4_096 || frame > 10_240 {
        return reject("a function's frame is too large");
    }
    let frame = frame as i32;
    let restore = [Op::GlobalGet(ix.depth), Op::I32Const(frame), Op::Numeric(I32_ADD), Op::GlobalSet(ix.depth)];
    let mut out = Vec::with_capacity(ops.len() + 32);
    out.extend([
        Op::GlobalGet(ix.depth),
        Op::I32Const(frame),
        Op::Numeric(I32_LE_U),
        Op::If(Bt::Empty),
        Op::I32Const(0),
        Op::GlobalSet(ix.depth),
        Op::Unreachable,
        Op::End,
        Op::GlobalGet(ix.depth),
        Op::I32Const(frame),
        Op::Numeric(I32_SUB),
        Op::GlobalSet(ix.depth),
    ]);
    let last = ops.len() - 1;
    for (i, op) in ops.into_iter().enumerate() {
        if i == last {
            out.extend(restore.clone());
            out.push(Op::Return);
        }
        if op == Op::Return {
            out.extend(restore.clone());
        }
        out.push(op);
    }
    Ok(out)
}

/// The memory-growth payment pass.
fn pay_for_growth(ix: &Instrumentation, ops: Vec<Op>, payment: u32) -> Vec<Op> {
    let mut out = Vec::with_capacity(ops.len());
    for op in ops {
        if op == Op::MemoryGrow {
            out.extend([
                Op::GlobalSet(ix.scratch),
                Op::GlobalGet(ix.scratch),
                Op::GlobalGet(ix.scratch),
                Op::Call(payment),
            ]);
        }
        out.push(op);
    }
    out
}

/// The `i32.eqz` opcode, for the translation.
pub const EQZ: u16 = I32_EQZ;
