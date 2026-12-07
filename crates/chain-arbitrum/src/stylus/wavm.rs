//! A program's module hash: the instrumented module translated to the fraud prover's instruction
//! form and hashed as Merkle trees.

use alloy_primitives::{B256, b256, keccak256};

use super::compile::{Bt, FuncType, Module, Op, Reject, numeric_is_refused_float};

fn k(parts: &[&[u8]]) -> B256 {
    keccak256(parts.concat())
}

fn b32(x: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&x.to_be_bytes());
    out
}

/// A value's hash.
pub fn value_hash(ty: u8, bits: u64) -> B256 {
    k(&[b"Value:", &[ty], &b32(bits)])
}

/// A function type's hash.
pub fn func_type_hash(t: &FuncType) -> B256 {
    k(&[b"Function type:", &b32(t.params.len() as u64), &t.params, &b32(t.results.len() as u64), &t.results])
}

/// The Merkle trees.
#[derive(Clone, Copy, Debug)]
enum Tree {
    Value,
    Function,
    Instruction,
    Table,
    Memory,
}

impl Tree {
    fn prefix(self) -> &'static [u8] {
        match self {
            Tree::Value => b"Value merkle tree:",
            Tree::Function => b"Function merkle tree:",
            Tree::Instruction => b"Instruction merkle tree:",
            Tree::Table => b"Table merkle tree:",
            Tree::Memory => b"Memory merkle tree:",
        }
    }

    fn empty_leaf(self) -> B256 {
        match self {
            Tree::Memory => k(&[b"Memory leaf:", &[0u8; 32]]),
            _ => B256::ZERO,
        }
    }

    fn node(self, left: &B256, right: &B256) -> B256 {
        k(&[self.prefix(), left.as_slice(), right.as_slice()])
    }

    /// One level up, an unpaired last node paired with `empty`.
    fn level(self, nodes: &mut Vec<B256>, empty: B256) {
        if nodes.len() % 2 == 1 {
            nodes.push(empty);
        }
        *nodes = nodes.chunks(2).map(|pair| self.node(&pair[0], &pair[1])).collect();
    }

    /// A list's root: zero for none, the leaf itself for one.
    fn root(self, mut nodes: Vec<B256>) -> B256 {
        match nodes.len() {
            0 => B256::ZERO,
            1 => nodes[0],
            _ => {
                let mut empty = self.empty_leaf();
                while nodes.len() > 1 {
                    self.level(&mut nodes, empty);
                    empty = self.node(&empty, &empty);
                }
                nodes[0]
            }
        }
    }
}

/// The memory's root: the complete tree of 2^27 leaves of 32 bytes.
fn memory_root(bytes: &[u8]) -> B256 {
    let tree = Tree::Memory;
    let empty_leaf = tree.empty_leaf();
    let mut nodes: Vec<B256> = bytes
        .chunks(32)
        .map(|chunk| if chunk.iter().all(|b| *b == 0) { empty_leaf } else { k(&[b"Memory leaf:", chunk]) })
        .collect();
    let mut empty = empty_leaf;
    for _ in 0..27 {
        if nodes.is_empty() {
            nodes.push(empty);
        }
        tree.level(&mut nodes, empty);
        empty = tree.node(&empty, &empty);
    }
    nodes[0]
}

/// An instruction: opcode, argument, and proof data if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Inst {
    opcode: u16,
    arg: u64,
    proof: Option<B256>,
}

const UNREACHABLE: u16 = 0x0000;
const RETURN: u16 = 0x000F;
const CALL: u16 = 0x0010;
const CALL_INDIRECT: u16 = 0x0011;
const DROP: u16 = 0x001A;
const SELECT: u16 = 0x001B;
const LOCAL_GET: u16 = 0x0020;
const LOCAL_SET: u16 = 0x0021;
const GLOBAL_GET: u16 = 0x0023;
const GLOBAL_SET: u16 = 0x0024;
const MEMORY_SIZE: u16 = 0x003F;
const MEMORY_GROW: u16 = 0x0040;
const I32_CONST: u16 = 0x0041;
const I64_CONST: u16 = 0x0042;
const F32_CONST: u16 = 0x0043;
const F64_CONST: u16 = 0x0044;
const I32_EQZ: u16 = 0x0045;
const I32_EQ: u16 = 0x0046;
const FRAME: u16 = 0x8002;
const JUMP: u16 = 0x8003;
const JUMP_IF: u16 = 0x8004;
const STASH: u16 = 0x8005;
const UNSTASH: u16 = 0x8006;
const DUP: u16 = 0x8008;
const XCALL: u16 = 0x8009;

/// A function's hash, over its instructions.
fn function_hash(insts: &[Inst]) -> B256 {
    let chunks = insts
        .chunks(64)
        .map(|chunk| {
            let mut data = Vec::with_capacity(14 + chunk.len() * 34);
            data.extend_from_slice(b"Instructions:");
            data.push(chunk.len() as u8);
            for inst in chunk {
                data.extend_from_slice(&inst.opcode.to_be_bytes());
                match inst.proof {
                    Some(proof) => data.extend_from_slice(proof.as_slice()),
                    None => data.extend_from_slice(&b32(inst.arg)),
                }
            }
            keccak256(&data)
        })
        .collect();
    k(&[b"Function:", Tree::Instruction.root(chunks).as_slice()])
}

fn plain(body: &[(u16, u64)]) -> Vec<Inst> {
    let mut insts = vec![Inst { opcode: FRAME, arg: 0, proof: None }];
    insts.extend(body.iter().map(|&(opcode, arg)| Inst { opcode, arg, proof: None }));
    insts.push(Inst { opcode: RETURN, arg: 0, proof: None });
    insts
}

/// The memory-fill internal function, Stylus 1–2 (`F1`) and from 3 (`F2`), and the copy.
const FILL_V1: B256 = b256!("0x061ad1a908efcf4949009989d939b354fd1cc309b9b48d5cdd5341a52525efac");
const FILL_V3: B256 = b256!("0x15edff4a01f9b2af5101e500a3907306031ddf998aac3c63b8bb18f5a6cd711f");
const COPY: B256 = b256!("0xa71e88046d59b820062f91cf764a730912cca83d8bf5c44dac5dd89d7d410269");

/// A label.
#[derive(Clone, Debug)]
struct Label {
    is_loop: bool,
    is_if: bool,
    entry: Option<i64>,
    params: i64,
    results: i64,
    exit: Option<i64>,
    /// A loop's destination, known when it opens.
    dest: Option<usize>,
    /// Jumps to patch with the destination when the label closes.
    pending: Vec<usize>,
    /// An `if`'s jump past its body, patched at its `else` or `end`.
    if_jump: Option<usize>,
}

struct Translator<'m> {
    module: &'m Module,
    insts: Vec<Inst>,
    labels: Vec<Label>,
    h: Option<i64>,
    internals_offset: u32,
}

impl Translator<'_> {
    fn emit(&mut self, opcode: u16, arg: u64) -> usize {
        self.insts.push(Inst { opcode, arg, proof: None });
        self.insts.len() - 1
    }

    fn label(&self, depth: u32) -> Result<usize, Reject> {
        self.labels.len().checked_sub(1 + depth as usize).ok_or(Reject("a branch past the function".into()))
    }

    /// A jump to label `l`'s destination: now for a loop, when it closes otherwise.
    fn jump_to(&mut self, opcode: u16, l: usize) {
        let at = self.emit(opcode, 0);
        match self.labels[l].dest {
            Some(dest) => self.insts[at].arg = dest as u64,
            None => self.labels[l].pending.push(at),
        }
    }

    fn arity_and_target(&self, l: usize) -> (i64, Option<i64>) {
        let label = &self.labels[l];
        if label.is_loop { (label.params, label.entry) } else { (label.results, label.exit) }
    }

    fn reshape(&mut self, arity: i64, extra: i64) {
        for _ in 0..arity {
            self.emit(STASH, 0);
        }
        for _ in 0..extra {
            self.emit(DROP, 0);
        }
        for _ in 0..arity {
            self.emit(UNSTASH, 0);
        }
    }

    /// An unconditional branch's instructions, from height `h`.
    fn branch(&mut self, l: usize, h: Option<i64>) -> Result<(), Reject> {
        let (arity, target) = self.arity_and_target(l);
        match (h, target) {
            (Some(h), Some(t)) if h > t => self.reshape(arity, h - t),
            (Some(h), Some(t)) if h < t => return Err(Reject("a branch below its target height".into())),
            _ => {}
        }
        self.jump_to(JUMP, l);
        Ok(())
    }

    /// The conditional one (`br_if`).
    fn branch_if(&mut self, l: usize) -> Result<(), Reject> {
        let h = self.h.map(|h| h - 1);
        let (arity, target) = self.arity_and_target(l);
        match (h, target) {
            (Some(h), Some(t)) if h > t => {
                self.emit(I32_EQZ, 0);
                let skip = self.emit(JUMP_IF, 0);
                self.reshape(arity, h - t);
                self.jump_to(JUMP, l);
                self.insts[skip].arg = self.insts.len() as u64;
            }
            (Some(h), Some(t)) if h < t => return Err(Reject("a branch below its target height".into())),
            _ => self.jump_to(JUMP_IF, l),
        }
        self.h = h;
        Ok(())
    }

    fn open(&mut self, bt: &Bt, is_loop: bool, is_if: bool, entry: Option<i64>) -> Result<(), Reject> {
        let (params, results) = match bt {
            Bt::Empty => (0, 0),
            Bt::Value(_) => (0, 1),
            Bt::Type(t) => {
                let ty = self.module.types.get(*t as usize).ok_or(Reject("a block of a missing type".into()))?;
                (ty.params.len() as i64, ty.results.len() as i64)
            }
        };
        let dest = is_loop.then_some(self.insts.len());
        self.labels.push(Label {
            is_loop,
            is_if,
            entry,
            params,
            results,
            exit: entry.map(|e| e + results - params),
            dest,
            pending: Vec::new(),
            if_jump: None,
        });
        Ok(())
    }

    fn adjust(&mut self, by: i64) {
        self.h = self.h.map(|h| h + by);
    }

    fn op(&mut self, op: &Op) -> Result<(), Reject> {
        match op {
            Op::Unreachable => {
                self.emit(UNREACHABLE, 0);
                self.h = None;
            }
            Op::Nop => {}
            Op::Block(bt) => self.open(bt, false, false, self.h)?,
            Op::Loop(bt) => self.open(bt, true, false, self.h)?,
            Op::If(bt) => {
                self.emit(I32_EQZ, 0);
                let jump = self.emit(JUMP_IF, 0);
                self.adjust(-1);
                self.open(bt, false, true, self.h)?;
                self.labels.last_mut().expect("just opened").if_jump = Some(jump);
            }
            Op::Else => {
                let l = self.labels.len() - 1;
                if !self.labels[l].is_if {
                    return Err(Reject("else outside an if".into()));
                }
                self.branch(l, self.h)?;
                let here = self.insts.len() as u64;
                if let Some(jump) = self.labels[l].if_jump.take() {
                    self.insts[jump].arg = here;
                }
                self.h = self.labels[l].entry;
            }
            Op::End => {
                let label = self.labels.pop().ok_or(Reject("end outside a block".into()))?;
                let here = self.insts.len() as u64;
                for at in label.pending {
                    self.insts[at].arg = here;
                }
                if let Some(jump) = label.if_jump {
                    self.insts[jump].arg = here;
                }
                self.h = label.exit;
            }
            Op::Br(d) => {
                let l = self.label(*d)?;
                self.branch(l, self.h)?;
                self.h = None;
            }
            Op::BrIf(d) => {
                let l = self.label(*d)?;
                self.branch_if(l)?;
            }
            Op::BrTable(targets, default) => {
                let h0 = self.h;
                let mut cases = Vec::with_capacity(targets.len());
                for (i, _) in targets.iter().enumerate() {
                    self.emit(DUP, 0);
                    self.emit(I32_CONST, i as u64);
                    self.emit(I32_EQ, 0);
                    cases.push(self.emit(JUMP_IF, 0));
                }
                let below = h0.map(|h| h - 1);
                self.emit(DROP, 0);
                let l = self.label(*default)?;
                self.branch(l, below)?;
                for (case, target) in cases.into_iter().zip(targets) {
                    self.insts[case].arg = self.insts.len() as u64;
                    self.emit(DROP, 0);
                    let l = self.label(*target)?;
                    self.branch(l, below)?;
                }
                self.h = None;
            }
            Op::Return => {
                self.branch(0, self.h)?;
                self.h = None;
            }
            Op::Call(f) => {
                let ty = self.module.function_type(*f).ok_or(Reject("a call to a missing function".into()))?;
                let by = ty.results.len() as i64 - ty.params.len() as i64;
                self.emit(CALL, u64::from(*f));
                self.adjust(by);
            }
            Op::CallIndirect { ty, table } => {
                let t =
                    self.module.types.get(*ty as usize).ok_or(Reject("an indirect call of a missing type".into()))?;
                let by = t.results.len() as i64 - t.params.len() as i64 - 1;
                let proof = k(&[b"Call indirect:", &u64::from(*table).to_be_bytes(), func_type_hash(t).as_slice()]);
                self.insts.push(Inst {
                    opcode: CALL_INDIRECT,
                    arg: u64::from(*table) | (u64::from(*ty) << 32),
                    proof: Some(proof),
                });
                self.adjust(by);
            }
            Op::Drop => {
                self.emit(DROP, 0);
                self.adjust(-1);
            }
            Op::Select => {
                self.emit(SELECT, 0);
                self.adjust(-2);
            }
            Op::LocalGet(i) => {
                self.emit(LOCAL_GET, u64::from(*i));
                self.adjust(1);
            }
            Op::LocalSet(i) => {
                self.emit(LOCAL_SET, u64::from(*i));
                self.adjust(-1);
            }
            Op::LocalTee(i) => {
                self.emit(DUP, 0);
                self.emit(LOCAL_SET, u64::from(*i));
            }
            Op::GlobalGet(i) => {
                self.emit(GLOBAL_GET, u64::from(*i));
                self.adjust(1);
            }
            Op::GlobalSet(i) => {
                self.emit(GLOBAL_SET, u64::from(*i));
                self.adjust(-1);
            }
            Op::Load(code, offset) => {
                self.emit(u16::from(*code), *offset);
            }
            Op::Store(code, offset) => {
                self.emit(u16::from(*code), *offset);
                self.adjust(-2);
            }
            Op::MemorySize => {
                self.emit(MEMORY_SIZE, 0);
                self.adjust(1);
            }
            Op::MemoryGrow => {
                self.emit(MEMORY_GROW, 0);
            }
            Op::I32Const(v) => {
                self.emit(I32_CONST, u64::from(*v as u32));
                self.adjust(1);
            }
            Op::I64Const(v) => {
                self.emit(I64_CONST, *v as u64);
                self.adjust(1);
            }
            Op::F32Const(bits) => {
                self.emit(F32_CONST, u64::from(*bits));
                self.adjust(1);
            }
            Op::F64Const(bits) => {
                self.emit(F64_CONST, *bits);
                self.adjust(1);
            }
            Op::Numeric(n) => {
                if numeric_is_refused_float(*n) {
                    return Err(Reject(format!("float operator {n:#x}")));
                }
                self.emit(*n, 0);
                if matches!(n, 0x46..=0x4F | 0x51..=0x5A | 0x6A..=0x78 | 0x7C..=0x8A) {
                    self.adjust(-1);
                }
            }
            Op::MemoryFill => {
                self.emit(CALL, u64::from(self.internals_offset + 4));
                self.adjust(-3);
            }
            Op::MemoryCopy => {
                self.emit(CALL, u64::from(self.internals_offset + 5));
                self.adjust(-3);
            }
        }
        Ok(())
    }
}

/// A defined function's instructions.
fn translate(module: &Module, index: usize, internals_offset: u32) -> Result<Vec<Inst>, Reject> {
    let function = &module.functions[index];
    let ty = &module.types[function.type_index as usize];
    let locals: Vec<B256> = ty.params.iter().chain(&function.locals).map(|t| value_hash(*t, 0)).collect();
    let mut t = Translator { module, insts: Vec::new(), labels: Vec::new(), h: Some(0), internals_offset };
    t.insts.push(Inst { opcode: FRAME, arg: 0, proof: Some(Tree::Value.root(locals)) });
    for p in (0..ty.params.len()).rev() {
        t.emit(LOCAL_SET, p as u64);
    }
    let results = ty.results.len() as i64;
    t.labels.push(Label {
        is_loop: false,
        is_if: false,
        entry: Some(0),
        params: 0,
        results,
        exit: Some(results),
        dest: None,
        pending: Vec::new(),
        if_jump: None,
    });
    for op in &function.ops {
        t.op(op)?;
    }
    if !t.labels.is_empty() {
        return Err(Reject("a function's labels don't close".into()));
    }
    t.emit(RETURN, 0);
    Ok(t.insts)
}

/// The total instructions activation allows across defined functions.
const MAX_INSTRUCTIONS: usize = 1 << 23;

/// The module hash of `module`, activated from code hashing to `codehash`.
pub fn module_hash(module: &Module, codehash: B256, stylus_version: u16) -> Result<B256, Reject> {
    let imports = module.imports.len() as u32;
    let internals_offset = imports + module.functions.len() as u32;
    let ix = module.instrumentation();

    let globals_root = Tree::Value.root(module.globals.iter().map(|g| value_hash(g.ty, g.bits)).collect());

    let size = module.memory_min as usize * 65_536;
    let mut memory = vec![0u8; size];
    for (offset, bytes) in &module.data {
        let start = *offset as usize;
        memory[start..start + bytes.len()].copy_from_slice(bytes);
    }
    let memory_hash = k(&[
        b"Memory:",
        &(size as u64).to_be_bytes(),
        &u64::from(module.memory_max).to_be_bytes(),
        memory_root(&memory).as_slice(),
    ]);

    let tables_root = Tree::Table
        .root(module.tables.iter().map(|initial| k(&[b"Table:", &[5], &initial.to_be_bytes(), &[0u8; 32]])).collect());

    let mut functions = Vec::with_capacity(module.imports.len() + module.functions.len() + 13);
    for (host, _) in &module.imports {
        functions.push(function_hash(&[
            Inst { opcode: FRAME, arg: 0, proof: None },
            Inst { opcode: XCALL, arg: (1 << 32) | (514 + *host as u64), proof: None },
            Inst { opcode: RETURN, arg: 0, proof: None },
        ]));
    }
    let mut total = 0;
    for index in 0..module.functions.len() {
        let insts = translate(module, index, internals_offset)?;
        total += insts.len();
        if total >= MAX_INSTRUCTIONS {
            return Err(Reject("more than 2^23 instructions".into()));
        }
        functions.push(function_hash(&insts));
    }
    let (ink, status, depth) = (u64::from(ix.ink), u64::from(ix.status), u64::from(ix.depth));
    functions.extend([
        function_hash(&plain(&[(0x002D, 0)])),
        function_hash(&plain(&[(0x0028, 0)])),
        function_hash(&plain(&[(0x003A, 0)])),
        function_hash(&plain(&[(0x0036, 0)])),
        if stylus_version >= 3 { FILL_V3 } else { FILL_V1 },
        COPY,
        function_hash(&plain(&[(GLOBAL_GET, ink)])),
        function_hash(&plain(&[(GLOBAL_GET, status)])),
        function_hash(&plain(&[(GLOBAL_SET, status), (GLOBAL_SET, ink)])),
        function_hash(&plain(&[(GLOBAL_GET, depth)])),
        function_hash(&plain(&[(GLOBAL_SET, depth)])),
        function_hash(&plain(&[(MEMORY_SIZE, 0)])),
        function_hash(&plain(&[(CALL, u64::from(module.entrypoint)), (I32_EQZ, 0), (I32_EQZ, 0)])),
    ]);
    let functions_root = Tree::Function.root(functions);

    let extra_hash = k(&[codehash.as_slice(), &stylus_version.to_be_bytes()]);
    Ok(k(&[
        b"Module:",
        globals_root.as_slice(),
        memory_hash.as_slice(),
        tables_root.as_slice(),
        functions_root.as_slice(),
        extra_hash.as_slice(),
        &internals_offset.to_be_bytes(),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stylus::compile::{I32, I64, analyze};
    use alloy_primitives::hex;

    #[test]
    fn known_constants() {
        assert_eq!(value_hash(I32, 0), b256!("0x0d3024a6ead6fc5681695076d5a8feb7d1c14185e6680907aa1b23aa39bd8177"));
        assert_eq!(value_hash(I64, 0), b256!("0xc6467937e69c7edede8ab00cca301a582012f1e358a3f50353570cc195d54434"));
        assert_eq!(
            Tree::Memory.empty_leaf(),
            b256!("0x391dd39afce31263417ecba6fce8200362c2feba760e8bc0659c37c2650b0ba8")
        );
        assert_eq!(memory_root(&[]), b256!("0x5d83874a762b2567da742f05d4e6850b4cc72e5b11de7a72a6e471d51f0520a4"));
        let memory_hash = |pages: u64, max: u64| {
            k(&[
                b"Memory:",
                &(pages * 65_536).to_be_bytes(),
                &max.to_be_bytes(),
                memory_root(&vec![0; pages as usize * 65_536]).as_slice(),
            ])
        };
        assert_eq!(memory_hash(1, 1), b256!("0x56b1c03cd97bdd99764fe57ad230bb682854703f895636023876489ef2e14150"));
        assert_eq!(memory_hash(0, 65_534), b256!("0x686fc55244c9de010e666cbaddbdf57bb389712af12003dbb1498222f3bf2dca"));
        assert_eq!(
            func_type_hash(&FuncType { params: vec![I32], results: vec![I32] }),
            b256!("0x4ee28deadc58fca77e4e4c8a0e460ff58ff2bf59466dd78e35c31c678709c9cb")
        );
        assert_eq!(
            function_hash(&plain(&[(0x002D, 0)])),
            b256!("0xbd95f684fd50b58e970c9a956191682ff89162ca06d3689c2a988e92a3d7c73e")
        );
        assert_eq!(
            function_hash(&plain(&[(0x0028, 0)])),
            b256!("0x772927c4d1c46b059114e2100171dc79a204f464965e581849bdf7e3bdc4d16c")
        );
        assert_eq!(
            function_hash(&plain(&[(0x003A, 0)])),
            b256!("0x9f42789908d8963b2da90d2fcb313eeae754f5d36bcbd78770d842b0dce64379")
        );
        assert_eq!(
            function_hash(&plain(&[(0x0036, 0)])),
            b256!("0x35d3ac8ba9e22b9ef9589ec6f45833097aee3e73fe279861f4f2193ae294967b")
        );
    }

    /// Arbitrum One's smallest program, block 460,356,019.
    #[test]
    fn the_smallest_program() {
        let wasm = hex!(
            "0061736d0100000001060160017f017f03020100050401010101071c02066d656d6f727902000f757365725f656e747279706f696e7400000a0601040041000b"
        );
        let module = analyze(&wasm, 2, 51, 128).unwrap();
        assert_eq!(module.ops_total, 31);
        let insts = translate(&module, 0, 1).unwrap();
        assert_eq!(insts.len(), 33);
        assert_eq!(function_hash(&insts), b256!("0x0e37ab1938c4a545349c59ec7e9b53a15a84640da9babd2f620984950bb142b7"));
        let (asm, init, cached) = module.costs(2).unwrap();
        assert_eq!((asm, init, cached, module.footprint()), (513_418, 18, 11, 1));
        assert_eq!(module.gas_terms(51).iter().sum::<u64>(), 63_084);
        let codehash = b256!("0x29aadbf076d0dcc549fc362add34ddd356447c8e95dce14fb2bec2e5891d7c8f");
        assert_eq!(
            module_hash(&module, codehash, 2).unwrap(),
            b256!("0x1888fb8ed0862b60fe3f570d97cd9f203cbdb7c476a19b5c3da42c07137d9a8a")
        );
    }
}
