//! Multi-dimensional gas: a transaction's gas by the resource it pays for, as the Arbitrum geth
//! fork records it (`arbitrum/multigas` and its uses in `core/vm` and `core/state_transition.go`,
//! LGPL-3.0, at the fork commit Nitro v3.12.4 pins, `0e446032`). ArbOS 60's pricing and its
//! multi-dimensional refund use the record.
//!
//! A [`Recorder`] keeps one record per running frame. A frame's operations record what they charge
//! to kinds other than computation as they charge it; a child frame's record joins its parent's
//! when the child returns; and when a frame ends, what it used beyond those charges and its
//! children's use is computation (WASM computation for a Stylus program's frame, which counts its
//! children's records instead). This gives the fork's figures: it charges every remaining cost of
//! an opcode, the gas it forwards and a halted frame's leftover gas to computation, and takes the
//! forwarded gas (with the call stipend) back off when the call returns.

/// The resource kinds (`ArbMultiGasConstraintsTypes.ResourceKind`).
pub const UNKNOWN: usize = 0;
pub const COMPUTATION: usize = 1;
pub const HISTORY_GROWTH: usize = 2;
pub const STORAGE_ACCESS_READ: usize = 3;
pub const STORAGE_ACCESS_WRITE: usize = 4;
pub const STORAGE_GROWTH: usize = 5;
pub const SINGLE_DIM: usize = 6;
pub const L2_CALLDATA: usize = 7;
pub const WASM_COMPUTATION: usize = 8;
pub const KINDS: usize = 9;

/// Gas by resource kind. Sums saturate, as the fork's do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MultiGas(pub [u64; KINDS]);

impl MultiGas {
    pub fn of(kind: usize, amount: u64) -> Self {
        let mut gas = Self::default();
        gas.add(kind, amount);
        gas
    }

    pub fn get(&self, kind: usize) -> u64 {
        self.0[kind]
    }

    pub fn add(&mut self, kind: usize, amount: u64) {
        self.0[kind] = self.0[kind].saturating_add(amount);
    }

    pub fn merge(&mut self, other: &Self) {
        for (gas, more) in self.0.iter_mut().zip(other.0) {
            *gas = gas.saturating_add(more);
        }
    }

    /// The single-dimensional total.
    pub fn total(&self) -> u64 {
        self.0.iter().fold(0u64, |sum, gas| sum.saturating_add(*gas))
    }
}

/// A transaction's intrinsic gas by kind (the fork's `IntrinsicMultiGas`, before Amsterdam): the
/// base and initcode words are computation, calldata is L2 calldata, the access list is storage
/// reads, and each EIP-7702 authorization is storage growth.
pub fn intrinsic(
    data: &[u8],
    access_list: Option<&alloy_eips::eip2930::AccessList>,
    authorizations: usize,
    create: bool,
    shanghai: bool,
) -> MultiGas {
    let mut gas = MultiGas::of(COMPUTATION, if create { 53_000 } else { 21_000 });
    gas.add(STORAGE_GROWTH, (authorizations as u64).saturating_mul(25_000));
    let non_zero = data.iter().filter(|b| **b != 0).count() as u64;
    let zero = data.len() as u64 - non_zero;
    gas.add(L2_CALLDATA, non_zero.saturating_mul(16));
    gas.add(L2_CALLDATA, zero.saturating_mul(4));
    if create && shanghai {
        gas.add(COMPUTATION, (data.len() as u64).div_ceil(32).saturating_mul(2));
    }
    if let Some(list) = access_list {
        gas.add(STORAGE_ACCESS_READ, (list.len() as u64).saturating_mul(2_400));
        gas.add(STORAGE_ACCESS_READ, (list.storage_keys_count() as u64).saturating_mul(1_900));
    }
    gas
}

#[derive(Clone, Copy, Debug, Default)]
struct Frame {
    record: MultiGas,
    /// What the frame's own operations recorded.
    own: u64,
    /// The gas its children used.
    children: u64,
    stylus: bool,
    /// A Stylus frame's rest is its WASM computation.
    residual: bool,
}

/// The running frames' records (one transaction's).
#[derive(Clone, Debug, Default)]
pub struct Recorder {
    on: bool,
    frames: Vec<Frame>,
}

impl Recorder {
    /// A new transaction, recorded if `on`.
    pub fn start(&mut self, on: bool) {
        self.on = on;
        self.frames.clear();
    }

    pub fn is_on(&self) -> bool {
        self.on
    }

    /// The running frame's operation charged `amount` to `kind`.
    pub fn record(&mut self, kind: usize, amount: u64) {
        if let Some(frame) = self.frames.last_mut() {
            frame.record.add(kind, amount);
            frame.own = frame.own.saturating_add(amount);
        }
    }

    /// A frame starts.
    pub fn enter(&mut self) {
        if self.on {
            self.frames.push(Frame::default());
        }
    }

    /// Drops what the running frame recorded (it has no children: a precompile call's).
    pub fn clear_frame(&mut self) {
        if let Some(frame) = self.frames.last_mut() {
            *frame = Frame { stylus: frame.stylus, residual: frame.residual, ..Frame::default() };
        }
    }

    /// The running frame is a Stylus program's; with `residual`, what it used beyond its record
    /// is WASM computation.
    pub fn mark_stylus(&mut self, residual: bool) {
        if let Some(frame) = self.frames.last_mut() {
            frame.stylus = true;
            frame.residual = residual;
        }
    }

    /// The running frame ends, having used `used` gas: its record, which joins its parent's.
    pub fn leave(&mut self, used: u64) -> MultiGas {
        if !self.on {
            return MultiGas::default();
        }
        let Some(frame) = self.frames.pop() else { return MultiGas::default() };
        let mut record = frame.record;
        if frame.stylus {
            if frame.residual {
                record.add(WASM_COMPUTATION, used.saturating_sub(record.total()));
            }
        } else {
            record.add(COMPUTATION, used.saturating_sub(frame.own).saturating_sub(frame.children));
        }
        if let Some(parent) = self.frames.last_mut() {
            parent.record.merge(&record);
            parent.children = parent.children.saturating_add(used);
        }
        record
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A call with value to a cold, empty account that uses nothing: the parent's computation is
    /// its own costs less the stipend the child returned unused (the fork's retained gas).
    #[test]
    fn a_frame_is_its_charges_its_children_and_the_rest_as_computation() {
        let mut recorder = Recorder::default();
        recorder.start(true);
        recorder.enter();
        // CALL: 100 static, 9,000 for the value, 2,500 cold, 25,000 for the new account, then the
        // child gets the rest plus the 2,300 stipend and returns it all.
        recorder.record(STORAGE_ACCESS_READ, 2_500);
        recorder.record(STORAGE_GROWTH, 25_000);
        recorder.enter();
        let child = recorder.leave(0);
        assert_eq!(child, MultiGas::default());
        let used = 100 + 9_000 + 2_500 + 25_000 - 2_300;
        let record = recorder.leave(used);
        let mut expected = MultiGas::default();
        expected.add(COMPUTATION, 100 + 9_000 - 2_300);
        expected.add(STORAGE_ACCESS_READ, 2_500);
        expected.add(STORAGE_GROWTH, 25_000);
        assert_eq!(record, expected);
        assert_eq!(record.total(), used);
    }

    #[test]
    fn a_stylus_frame_counts_the_rest_as_wasm_computation() {
        let mut recorder = Recorder::default();
        recorder.start(true);
        recorder.enter();
        recorder.mark_stylus(true);
        recorder.record(HISTORY_GROWTH, 256);
        recorder.enter();
        recorder.record(STORAGE_ACCESS_READ, 2_000);
        recorder.leave(2_100);
        let record = recorder.leave(10_000);
        assert_eq!(record.get(STORAGE_ACCESS_READ), 2_000);
        assert_eq!(record.get(COMPUTATION), 100);
        assert_eq!(record.get(WASM_COMPUTATION), 10_000 - 256 - 2_100);
        // Off: nothing is kept.
        recorder.start(false);
        recorder.enter();
        recorder.record(COMPUTATION, 5);
        assert_eq!(recorder.leave(5), MultiGas::default());
    }
}
