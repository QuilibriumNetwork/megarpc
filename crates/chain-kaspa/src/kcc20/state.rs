//! KCC-20's token state and the programs that carry it.
//!
//! A KCC-20 output is locked to the P2SH hash of its program `R = prefix || EncodeState(state)
//! || suffix` (KCC-1 Sections 3.6 and 3.7). Its state shows in `R` when the output is spent (the
//! spender pushes `R`, and consensus checks it against the hash), and, when it is created, only
//! in what the creating invocation was given: a state is taken as an output's when the program
//! it makes hashes to the output's script.
//!
//! The templates megarpc knows are the reference implementation's (argent-lang/kcc20-reference,
//! ISC; its KCC20 actor takes no deployment parameters, so every token built with it shares one
//! template): the tokens on mainnet so far use it.

use std::sync::LazyLock;

use super::abi::{self, push_explicit};

/// The canonical encoding of a KCC-20 state is this long (six explicit pushes).
pub const ENCODED_LEN: usize = 112;

/// `KCC20State` (KCC-20 Section 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct State {
    pub amount: i64,
    pub owner: [u8; 32],
    pub owner_scheme: u8,
    pub borrow_scheme: u8,
    pub borrow_guard: [u8; 32],
    pub extension: [u8; 32],
}

impl State {
    /// `EncodeState`: each field as `PushExplicit` of its payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCODED_LEN);
        push_explicit(&abi::int8(self.amount), &mut out);
        push_explicit(&self.owner, &mut out);
        push_explicit(&[self.owner_scheme], &mut out);
        push_explicit(&[self.borrow_scheme], &mut out);
        push_explicit(&self.borrow_guard, &mut out);
        push_explicit(&self.extension, &mut out);
        out
    }

    /// An encoded state, which must be exactly the canonical encoding of what it decodes to.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let p = abi::pushes(bytes)?;
        let [amount, owner, owner_scheme, borrow_scheme, borrow_guard, extension] = p[..] else { return None };
        let state = Self {
            amount: abi::read_int8(amount)?,
            owner: owner.try_into().ok()?,
            owner_scheme: single(owner_scheme)?,
            borrow_scheme: single(borrow_scheme)?,
            borrow_guard: borrow_guard.try_into().ok()?,
            extension: extension.try_into().ok()?,
        };
        (state.encode() == bytes).then_some(state)
    }

    /// The states an invocation's arguments could hold: every run of six consecutive pushes
    /// that decodes as one `KCC20State` argument (each field a `PushMinimal` of its payload, the
    /// amount a ScriptNum) or as an array of them (each field's payloads grouped into one push,
    /// KCC-1 Section 3.4.6). Only a state whose program hashes to an output's script is taken,
    /// so trying more than the entrypoint passed costs nothing but time.
    pub fn candidates(arguments: &[&[u8]], out: &mut Vec<Self>) {
        for run in arguments.windows(6) {
            let [amount, owner, owner_scheme, borrow_scheme, borrow_guard, extension] = run else { continue };
            // One record.
            if owner.len() == 32
                && borrow_guard.len() == 32
                && extension.len() == 32
                && let (Some(amount), Some(owner_scheme), Some(borrow_scheme)) =
                    (abi::read_script_num(amount), single(owner_scheme), single(borrow_scheme))
            {
                out.push(Self {
                    amount,
                    owner: (*owner).try_into().expect("32 bytes"),
                    owner_scheme,
                    borrow_scheme,
                    borrow_guard: (*borrow_guard).try_into().expect("32 bytes"),
                    extension: (*extension).try_into().expect("32 bytes"),
                });
            }
            // An array of records.
            let n = owner_scheme.len();
            if n > 0
                && amount.len() == 8 * n
                && owner.len() == 32 * n
                && borrow_scheme.len() == n
                && borrow_guard.len() == 32 * n
                && extension.len() == 32 * n
            {
                for i in 0..n {
                    let Some(value) = abi::read_int8(&amount[8 * i..8 * i + 8]) else { continue };
                    let field = |b: &[u8]| -> [u8; 32] { b[32 * i..32 * i + 32].try_into().expect("32 bytes") };
                    out.push(Self {
                        amount: value,
                        owner: field(owner),
                        owner_scheme: owner_scheme[i],
                        borrow_scheme: borrow_scheme[i],
                        borrow_guard: field(borrow_guard),
                        extension: field(extension),
                    });
                }
            }
        }
    }
}

fn single(payload: &[u8]) -> Option<u8> {
    match payload {
        [b] => Some(*b),
        _ => None,
    }
}

/// A KCC20 program's template, cut around its `KCC20State` (the view a continuation changes).
#[derive(Debug)]
pub struct Template {
    /// The template's hash (KCC-1 Section 3.7.3, of its canonical cut).
    pub hash: [u8; 32],
    prefix: Vec<u8>,
    suffix: Vec<u8>,
}

impl Template {
    /// The program carrying `state`.
    pub fn program(&self, state: &State) -> Vec<u8> {
        [self.prefix.as_slice(), &state.encode(), &self.suffix].concat()
    }

    /// The script an output carrying `state` is locked with.
    pub fn script(&self, state: &State) -> [u8; 35] {
        abi::p2sh(&self.program(state))
    }

    /// The state a program carries, if it is this template's.
    pub fn state_of(&self, program: &[u8]) -> Option<State> {
        let rest = program.strip_prefix(self.prefix.as_slice())?.strip_suffix(self.suffix.as_slice())?;
        (rest.len() == ENCODED_LEN).then(|| State::decode(rest)).flatten()
    }
}

/// The reference KCC20 actor's program (argent-lang/kcc20-reference at 27f8403f,
/// `fixtures/public-mint/artifact.json`, compiled by argentc 0.1.0), with its state zeroed: its
/// canonical state is bytes 1..146, its template-hash context field and then the token state.
const REFERENCE_PROGRAM: &[u8] = include_bytes!("kcc20-reference.bin");

/// The templates megarpc recognizes, the reference one first.
pub static TEMPLATES: LazyLock<Vec<Template>> = LazyLock::new(|| {
    let (head, rest) = REFERENCE_PROGRAM.split_at(1);
    let suffix = &rest[33 + ENCODED_LEN..];
    let hash = abi::template_hash(head, suffix);
    let mut prefix = head.to_vec();
    push_explicit(&hash, &mut prefix);
    vec![Template { hash, prefix, suffix: suffix.to_vec() }]
});

/// The template a program is, with the state it carries.
pub fn recognize(program: &[u8]) -> Option<(&'static Template, State)> {
    TEMPLATES.iter().find_map(|t| t.state_of(program).map(|s| (t, s)))
}
