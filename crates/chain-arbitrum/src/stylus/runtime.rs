//! Running an activated program: its instrumented module (`compile::Module`), interpreted. Ink and
//! the stack budget live in the instrumentation's globals, so metering and the depth limit happen
//! where the instrumentation puts them; host imports go to an [`Imports`].

use super::compile::{Bt, Module, Op};

/// How a run ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success(Vec<u8>),
    Revert(Vec<u8>),
    Failure,
    OutOfInk,
    OutOfStack,
}

/// Why execution stopped abnormally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trap {
    /// A WebAssembly trap or a failing host import.
    Failure(String),
    /// Ink ran out in a host import (the program is marked out of ink).
    OutOfInk,
    /// `exit_early(status)`.
    Exit(u32),
    /// An error that isn't the program's: execution can't go on.
    Fatal(String),
}

fn fail<T>(why: impl Into<String>) -> Result<T, Trap> {
    Err(Trap::Failure(why.into()))
}

/// The host imports a running program calls.
pub trait Imports {
    /// Host function `host` (its number in `compile::HOST_FUNCTIONS`) with `args`.
    fn call(&mut self, instance: &mut Instance<'_>, host: usize, args: &[u64]) -> Result<Vec<u64>, Trap>;
}

/// Where each structured operator's `else` and `end` are.
#[derive(Clone, Debug, Default)]
struct Control {
    end: Vec<usize>,
    else_at: Vec<Option<usize>>,
}

fn control_of(ops: &[Op]) -> Result<Control, String> {
    let mut control = Control { end: vec![0; ops.len()], else_at: vec![None; ops.len()] };
    let mut open: Vec<usize> = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        match op {
            Op::Block(_) | Op::Loop(_) | Op::If(_) => open.push(i),
            Op::Else => {
                let at = *open.last().ok_or("else outside a block")?;
                control.else_at[at] = Some(i);
            }
            Op::End => {
                if let Some(at) = open.pop() {
                    control.end[at] = i;
                }
            }
            _ => {}
        }
    }
    Ok(control)
}

#[derive(Clone, Copy, Debug)]
struct Label {
    /// Where a branch to it continues.
    cont: usize,
    /// A loop's label stays when a branch to it continues the loop.
    is_loop: bool,
    /// The operand stack's height below its values.
    height: usize,
    /// The values a branch to it carries.
    arity: usize,
}

struct Frame {
    func: usize,
    pc: usize,
    locals: Vec<u64>,
    stack_base: usize,
    labels_base: usize,
    results: usize,
}

/// A program instantiated for one run: its memory, globals and tables.
pub struct Instance<'m> {
    pub module: &'m Module,
    pub memory: Vec<u8>,
    pub globals: Vec<u64>,
    tables: Vec<Vec<Option<u32>>>,
    controls: Vec<Control>,
    stylus_version: u16,
    ink: usize,
    status: usize,
    depth: usize,
}

const PAGE: usize = 65_536;

impl<'m> Instance<'m> {
    /// A fresh instance with `ink` and a stack budget of `max_depth`.
    pub fn new(module: &'m Module, stylus_version: u16, ink: u64, max_depth: u32) -> Result<Self, Trap> {
        let mut memory = vec![0u8; module.memory_min as usize * PAGE];
        for (offset, bytes) in &module.data {
            memory[*offset as usize..*offset as usize + bytes.len()].copy_from_slice(bytes);
        }
        let mut tables: Vec<Vec<Option<u32>>> = module.tables.iter().map(|n| vec![None; *n as usize]).collect();
        for (table, offset, funcs) in &module.elements {
            let table = &mut tables[*table as usize];
            for (i, f) in funcs.iter().enumerate() {
                table[*offset as usize + i] = Some(*f);
            }
        }
        let controls =
            module.functions.iter().map(|f| control_of(&f.ops)).collect::<Result<_, _>>().map_err(Trap::Fatal)?;
        let mut globals: Vec<u64> = module.globals.iter().map(|g| g.bits).collect();
        let ix = module.instrumentation();
        globals[ix.ink as usize] = ink;
        globals[ix.status as usize] = 0;
        globals[ix.depth as usize] = u64::from(max_depth);
        Ok(Self {
            module,
            memory,
            globals,
            tables,
            controls,
            stylus_version,
            ink: ix.ink as usize,
            status: ix.status as usize,
            depth: ix.depth as usize,
        })
    }

    pub fn ink_left(&self) -> u64 {
        self.globals[self.ink]
    }

    pub fn out_of_ink(&self) -> bool {
        self.globals[self.status] as u32 != 0
    }

    /// `buy ink`.
    pub fn buy_ink(&mut self, ink: u64) -> Result<(), Trap> {
        self.require_ink(ink)?;
        self.globals[self.ink] -= ink;
        Ok(())
    }

    /// `require ink`: the check alone.
    pub fn require_ink(&mut self, ink: u64) -> Result<(), Trap> {
        if self.out_of_ink() || self.globals[self.ink] < ink {
            self.globals[self.ink] = 0;
            self.globals[self.status] = 1;
            return Err(Trap::OutOfInk);
        }
        Ok(())
    }

    /// The bytes at `ptr..ptr + len` (a zero-length access past the end fails too).
    pub fn read(&self, ptr: u32, len: u32) -> Result<&[u8], Trap> {
        let (start, end) = (ptr as usize, ptr as usize + len as usize);
        if end > self.memory.len() {
            return fail("a host read out of bounds");
        }
        Ok(&self.memory[start..end])
    }

    pub fn read32(&self, ptr: u32) -> Result<[u8; 32], Trap> {
        Ok(self.read(ptr, 32)?.try_into().expect("32 bytes"))
    }

    pub fn write(&mut self, ptr: u32, data: &[u8]) -> Result<(), Trap> {
        let (start, end) = (ptr as usize, ptr as usize + data.len());
        if end > self.memory.len() {
            return fail("a host write out of bounds");
        }
        self.memory[start..end].copy_from_slice(data);
        Ok(())
    }

    fn pages(&self) -> u32 {
        (self.memory.len() / PAGE) as u32
    }

    /// Runs `user_entrypoint(arg)`, classifying how it ends.
    pub fn run(&mut self, imports: &mut dyn Imports, arg: u32) -> Result<Outcome, Trap> {
        let entry = self.module.entrypoint;
        match self.execute(imports, entry, arg) {
            Ok(status) => Ok(if status == 0 { Outcome::Success(Vec::new()) } else { Outcome::Revert(Vec::new()) }),
            Err(Trap::Fatal(why)) => Err(Trap::Fatal(why)),
            Err(trap) => Ok(if self.globals[self.depth] as u32 == 0 {
                Outcome::OutOfStack
            } else if self.out_of_ink() {
                Outcome::OutOfInk
            } else if let Trap::Exit(status) = trap {
                if status == 0 { Outcome::Success(Vec::new()) } else { Outcome::Revert(Vec::new()) }
            } else {
                Outcome::Failure
            }),
        }
    }

    fn mem_index(&self, base: u64, offset: u64, size: usize) -> Result<usize, Trap> {
        let at = (base as u32 as u64).saturating_add(offset);
        if at.saturating_add(size as u64) > self.memory.len() as u64 {
            return fail("memory out of bounds");
        }
        Ok(at as usize)
    }

    /// Runs function `entry` with one argument to its return.
    fn execute(&mut self, imports: &mut dyn Imports, entry: u32, arg: u32) -> Result<u32, Trap> {
        let module = self.module;
        let mut stack: Vec<u64> = vec![u64::from(arg)];
        let mut labels: Vec<Label> = Vec::new();
        let mut frames: Vec<Frame> = Vec::new();
        let imports_len = module.imports.len();

        // Enters function `f`, its parameters on the stack, or calls the import.
        macro_rules! call {
            ($f:expr) => {{
                let f = $f as usize;
                let ty =
                    module.function_type(f as u32).ok_or_else(|| Trap::Fatal("a call to a missing function".into()))?;
                let params = ty.params.len();
                if stack.len() < params {
                    return Err(Trap::Fatal("a stack underflow".into()));
                }
                if f < imports_len {
                    let args: Vec<u64> = stack.split_off(stack.len() - params);
                    let host = module.imports[f].0;
                    let results = imports.call(self, host, &args)?;
                    stack.extend(results);
                } else {
                    let index = f - imports_len;
                    let function = &module.functions[index];
                    let mut locals: Vec<u64> = stack.split_off(stack.len() - params);
                    locals.extend(std::iter::repeat_n(0, function.locals.len()));
                    frames.push(Frame {
                        func: index,
                        pc: 0,
                        locals,
                        stack_base: stack.len(),
                        labels_base: labels.len(),
                        results: ty.results.len(),
                    });
                }
            }};
        }
        call!(entry);
        if frames.is_empty() {
            // The entrypoint is an import (valid, if odd).
            return Ok(stack.pop().unwrap_or(0) as u32);
        }

        macro_rules! pop {
            () => {
                stack.pop().ok_or_else(|| Trap::Fatal("a stack underflow".into()))?
            };
        }
        macro_rules! push {
            ($v:expr) => {
                stack.push($v)
            };
        }

        loop {
            let (func, pc) = {
                let frame = frames.last_mut().expect("a frame runs");
                frame.pc += 1;
                (frame.func, frame.pc - 1)
            };
            let op = &module.functions[func].ops[pc];
            // Returns from the running function, its results kept.
            macro_rules! ret {
                () => {{
                    let frame = frames.pop().expect("a frame runs");
                    let results = stack.split_off(stack.len() - frame.results);
                    stack.truncate(frame.stack_base);
                    stack.extend(results);
                    labels.truncate(frame.labels_base);
                    if frames.is_empty() {
                        return Ok(stack.pop().unwrap_or(0) as u32);
                    }
                }};
            }
            // Branches `depth` labels out (the function's own label returns).
            macro_rules! branch {
                ($depth:expr) => {{
                    let depth = $depth as usize;
                    let inside = labels.len() - frames.last().expect("a frame runs").labels_base;
                    if depth >= inside {
                        ret!();
                    } else {
                        let li = labels.len() - 1 - depth;
                        let label = labels[li];
                        let values = stack.split_off(stack.len() - label.arity);
                        stack.truncate(label.height);
                        stack.extend(values);
                        labels.truncate(if label.is_loop { li + 1 } else { li });
                        frames.last_mut().expect("a frame runs").pc = label.cont;
                    }
                }};
            }
            let block_arity = |bt: &Bt| -> (usize, usize) {
                match bt {
                    Bt::Empty => (0, 0),
                    Bt::Value(_) => (0, 1),
                    Bt::Type(t) => module.types.get(*t as usize).map_or((0, 0), |t| (t.params.len(), t.results.len())),
                }
            };
            match op {
                Op::Unreachable => return fail("unreachable"),
                Op::Nop => {}
                Op::Block(bt) => {
                    let (params, results) = block_arity(bt);
                    let end = self.controls[func].end[pc];
                    labels.push(Label { cont: end + 1, is_loop: false, height: stack.len() - params, arity: results });
                }
                Op::Loop(bt) => {
                    let (params, _) = block_arity(bt);
                    labels.push(Label { cont: pc + 1, is_loop: true, height: stack.len() - params, arity: params });
                }
                Op::If(bt) => {
                    let (params, results) = block_arity(bt);
                    let cond = pop!() as u32;
                    let end = self.controls[func].end[pc];
                    labels.push(Label { cont: end + 1, is_loop: false, height: stack.len() - params, arity: results });
                    if cond == 0 {
                        let frame = frames.last_mut().expect("a frame runs");
                        match self.controls[func].else_at[pc] {
                            Some(e) => frame.pc = e + 1,
                            None => {
                                labels.pop();
                                frame.pc = end + 1;
                            }
                        }
                    }
                }
                Op::Else => {
                    let label = labels.pop().ok_or_else(|| Trap::Fatal("else outside a block".into()))?;
                    frames.last_mut().expect("a frame runs").pc = label.cont;
                }
                Op::End => {
                    if labels.len() > frames.last().expect("a frame runs").labels_base {
                        labels.pop();
                    } else {
                        ret!();
                    }
                }
                Op::Br(d) => branch!(*d),
                Op::BrIf(d) => {
                    if pop!() as u32 != 0 {
                        branch!(*d);
                    }
                }
                Op::BrTable(targets, default) => {
                    let i = pop!() as u32 as usize;
                    let d = targets.get(i).copied().unwrap_or(*default);
                    branch!(d);
                }
                Op::Return => ret!(),
                Op::Call(f) => call!(*f),
                Op::CallIndirect { ty, table } => {
                    let i = pop!() as u32 as usize;
                    let f = self
                        .tables
                        .get(*table as usize)
                        .and_then(|t| t.get(i))
                        .copied()
                        .flatten()
                        .ok_or(Trap::Failure("an indirect call to no function".into()))?;
                    let want = module.types.get(*ty as usize);
                    if module.function_type(f) != want {
                        return fail("an indirect call of the wrong type");
                    }
                    call!(f);
                }
                Op::Drop => {
                    pop!();
                }
                Op::Select => {
                    let c = pop!() as u32;
                    let b = pop!();
                    let a = pop!();
                    push!(if c != 0 { a } else { b });
                }
                Op::LocalGet(i) => {
                    let v = frames.last().expect("a frame runs").locals[*i as usize];
                    push!(v);
                }
                Op::LocalSet(i) => {
                    let v = pop!();
                    frames.last_mut().expect("a frame runs").locals[*i as usize] = v;
                }
                Op::LocalTee(i) => {
                    let v = *stack.last().ok_or_else(|| Trap::Fatal("a stack underflow".into()))?;
                    frames.last_mut().expect("a frame runs").locals[*i as usize] = v;
                }
                Op::GlobalGet(i) => push!(self.globals[*i as usize]),
                Op::GlobalSet(i) => {
                    let v = pop!();
                    self.globals[*i as usize] = v;
                }
                Op::Load(code, offset) => {
                    let base = pop!();
                    let size = match code {
                        0x28 | 0x2A | 0x34 | 0x35 => 4,
                        0x29 | 0x2B => 8,
                        0x2C | 0x2D | 0x30 | 0x31 => 1,
                        _ => 2,
                    };
                    let at = self.mem_index(base, *offset, size)?;
                    let mut raw = [0u8; 8];
                    raw[..size].copy_from_slice(&self.memory[at..at + size]);
                    let v = u64::from_le_bytes(raw);
                    push!(match code {
                        0x2C => (v as u8 as i8 as i32 as u32) as u64,
                        0x2E => (v as u16 as i16 as i32 as u32) as u64,
                        0x30 => v as u8 as i8 as i64 as u64,
                        0x32 => v as u16 as i16 as i64 as u64,
                        0x34 => v as u32 as i32 as i64 as u64,
                        _ => v,
                    });
                }
                Op::Store(code, offset) => {
                    let v = pop!();
                    let base = pop!();
                    let size = match code {
                        0x36 | 0x38 | 0x3E => 4,
                        0x37 | 0x39 => 8,
                        0x3A | 0x3C => 1,
                        _ => 2,
                    };
                    let at = self.mem_index(base, *offset, size)?;
                    self.memory[at..at + size].copy_from_slice(&v.to_le_bytes()[..size]);
                }
                Op::MemorySize => push!(u64::from(self.pages())),
                Op::MemoryGrow => {
                    let delta = pop!() as u32;
                    let old = self.pages();
                    match old.checked_add(delta) {
                        Some(new) if new <= module.memory_max => {
                            self.memory.resize(new as usize * PAGE, 0);
                            push!(u64::from(old));
                        }
                        _ => push!(u64::from(u32::MAX)),
                    }
                }
                Op::I32Const(v) => push!(u64::from(*v as u32)),
                Op::I64Const(v) => push!(*v as u64),
                Op::F32Const(bits) => push!(u64::from(*bits)),
                Op::F64Const(bits) => push!(*bits),
                Op::MemoryCopy => {
                    let n = pop!() as u32 as usize;
                    let src = pop!() as u32 as usize;
                    let dst = pop!() as u32 as usize;
                    if src + n > self.memory.len() || dst + n > self.memory.len() {
                        return fail("memory.copy out of bounds");
                    }
                    self.memory.copy_within(src..src + n, dst);
                }
                Op::MemoryFill => {
                    let n = pop!() as u32 as usize;
                    let value = pop!() as u32;
                    let dst = pop!() as u32 as usize;
                    if dst + n > self.memory.len() {
                        return fail("memory.fill out of bounds");
                    }
                    // The low byte: Stylus 3, and the releases that ran Stylus 2's history before
                    // trapping on larger values was introduced (an open question there).
                    let _ = self.stylus_version;
                    self.memory[dst..dst + n].fill(value as u8);
                }
                Op::Numeric(n) => {
                    let n = *n;
                    match n {
                        // i32 comparisons.
                        0x45 => {
                            let a = pop!() as u32;
                            push!(u64::from(a == 0));
                        }
                        0x46..=0x4F => {
                            let b = pop!() as u32;
                            let a = pop!() as u32;
                            let (sa, sb) = (a as i32, b as i32);
                            push!(u64::from(match n {
                                0x46 => a == b,
                                0x47 => a != b,
                                0x48 => sa < sb,
                                0x49 => a < b,
                                0x4A => sa > sb,
                                0x4B => a > b,
                                0x4C => sa <= sb,
                                0x4D => a <= b,
                                0x4E => sa >= sb,
                                _ => a >= b,
                            }));
                        }
                        0x50 => {
                            let a = pop!();
                            push!(u64::from(a == 0));
                        }
                        0x51..=0x5A => {
                            let b = pop!();
                            let a = pop!();
                            let (sa, sb) = (a as i64, b as i64);
                            push!(u64::from(match n {
                                0x51 => a == b,
                                0x52 => a != b,
                                0x53 => sa < sb,
                                0x54 => a < b,
                                0x55 => sa > sb,
                                0x56 => a > b,
                                0x57 => sa <= sb,
                                0x58 => a <= b,
                                0x59 => sa >= sb,
                                _ => a >= b,
                            }));
                        }
                        0x67..=0x69 => {
                            let a = pop!() as u32;
                            push!(u64::from(match n {
                                0x67 => a.leading_zeros(),
                                0x68 => a.trailing_zeros(),
                                _ => a.count_ones(),
                            }));
                        }
                        0x6A..=0x78 => {
                            let b = pop!() as u32;
                            let a = pop!() as u32;
                            let (sa, sb) = (a as i32, b as i32);
                            let v: u32 = match n {
                                0x6A => a.wrapping_add(b),
                                0x6B => a.wrapping_sub(b),
                                0x6C => a.wrapping_mul(b),
                                0x6D => {
                                    if b == 0 || (sa == i32::MIN && sb == -1) {
                                        return fail("integer division");
                                    }
                                    (sa / sb) as u32
                                }
                                0x6E => {
                                    if b == 0 {
                                        return fail("division by zero");
                                    }
                                    a / b
                                }
                                0x6F => {
                                    if b == 0 {
                                        return fail("division by zero");
                                    }
                                    sa.wrapping_rem(sb) as u32
                                }
                                0x70 => {
                                    if b == 0 {
                                        return fail("division by zero");
                                    }
                                    a % b
                                }
                                0x71 => a & b,
                                0x72 => a | b,
                                0x73 => a ^ b,
                                0x74 => a.wrapping_shl(b),
                                0x75 => sa.wrapping_shr(b) as u32,
                                0x76 => a.wrapping_shr(b),
                                0x77 => a.rotate_left(b % 32),
                                _ => a.rotate_right(b % 32),
                            };
                            push!(u64::from(v));
                        }
                        0x79..=0x7B => {
                            let a = pop!();
                            push!(u64::from(match n {
                                0x79 => a.leading_zeros(),
                                0x7A => a.trailing_zeros(),
                                _ => a.count_ones(),
                            }));
                        }
                        0x7C..=0x8A => {
                            let b = pop!();
                            let a = pop!();
                            let (sa, sb) = (a as i64, b as i64);
                            let v: u64 = match n {
                                0x7C => a.wrapping_add(b),
                                0x7D => a.wrapping_sub(b),
                                0x7E => a.wrapping_mul(b),
                                0x7F => {
                                    if b == 0 || (sa == i64::MIN && sb == -1) {
                                        return fail("integer division");
                                    }
                                    (sa / sb) as u64
                                }
                                0x80 => {
                                    if b == 0 {
                                        return fail("division by zero");
                                    }
                                    a / b
                                }
                                0x81 => {
                                    if b == 0 {
                                        return fail("division by zero");
                                    }
                                    sa.wrapping_rem(sb) as u64
                                }
                                0x82 => {
                                    if b == 0 {
                                        return fail("division by zero");
                                    }
                                    a % b
                                }
                                0x83 => a & b,
                                0x84 => a | b,
                                0x85 => a ^ b,
                                0x86 => a.wrapping_shl(b as u32),
                                0x87 => sa.wrapping_shr(b as u32) as u64,
                                0x88 => a.wrapping_shr(b as u32),
                                0x89 => a.rotate_left((b % 64) as u32),
                                _ => a.rotate_right((b % 64) as u32),
                            };
                            push!(v);
                        }
                        0xA7 => {
                            let a = pop!();
                            push!(u64::from(a as u32));
                        }
                        0xAC => {
                            let a = pop!() as u32;
                            push!(a as i32 as i64 as u64);
                        }
                        0xAD => {
                            let a = pop!() as u32;
                            push!(u64::from(a));
                        }
                        // Reinterpretations move bits unchanged.
                        0xBC..=0xBF => {}
                        0xC0 => {
                            let a = pop!() as u32;
                            push!(u64::from(a as u8 as i8 as i32 as u32));
                        }
                        0xC1 => {
                            let a = pop!() as u32;
                            push!(u64::from(a as u16 as i16 as i32 as u32));
                        }
                        0xC2 => {
                            let a = pop!();
                            push!(a as u8 as i8 as i64 as u64);
                        }
                        0xC3 => {
                            let a = pop!();
                            push!(a as u16 as i16 as i64 as u64);
                        }
                        0xC4 => {
                            let a = pop!();
                            push!(a as u32 as i32 as i64 as u64);
                        }
                        // Activation refuses every other numeric operator (float arithmetic).
                        other => return Err(Trap::Fatal(format!("operator {other:#x} in an activated program"))),
                    }
                }
            }
        }
    }
}
