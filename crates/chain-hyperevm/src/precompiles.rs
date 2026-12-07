//! HyperEVM's precompiles: Cancun's, repriced from rule set V2, and the read precompiles, which
//! answer HyperCore's state from the block's record (a replay never computes them).

use std::collections::HashSet;
use std::sync::Arc;

use alloy_primitives::{Address, Bytes};
use evm2::evm::PrewarmSet;
use evm2::evm::precompile::{PrecompileOutput, PrecompileProvider};
use evm2::interpreter::{GasTracker, Message};
use evm2::precompiles::{MODEXP_OSAKA, MovePrecompileError, PrecompileError, PrecompileHalt, PrecompileId, Precompiles};
use evm2::{BaseEvmTypes, SpecId};

use crate::record::{BlockRecord, CallResult, ReadCalls};
use crate::spec::{Network, READ_PRECOMPILE_RANGE_FROM, Rules};

/// The first read-precompile address, `0x…0800`.
pub const READ_PRECOMPILE_FIRST: u16 = 0x0800;
/// The highest read precompile a block without `highest_precompile_address` has, `0x…080D`.
pub const READ_PRECOMPILE_DEFAULT_HIGHEST: u16 = 0x080d;

fn low_address(n: u16) -> Address {
    let mut a = [0u8; 20];
    a[18..].copy_from_slice(&n.to_be_bytes());
    Address::from(a)
}

/// A block's read precompiles: which addresses are ones, and the answers its record holds.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct ReadPrecompiles {
    set: HashSet<Address>,
    calls: ReadCalls,
}

/// An answer to a read-precompile call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Ok { gas_used: u64, output: Bytes },
    /// The frame fails, using all its gas.
    Fail,
    /// The block can't be replayed.
    Unexpected,
}

impl ReadPrecompiles {
    /// Block `number`'s set S and answers, from its record.
    pub fn for_block(number: u64, record: &BlockRecord) -> Self {
        Self::new(number, record.precompile_calls.clone(), record.highest_precompile_address)
    }

    /// Block `number`'s set S and answers, from a record's `read_precompile_calls` and
    /// `highest_precompile_address`.
    pub fn new(number: u64, calls: ReadCalls, highest: Option<Address>) -> Self {
        let mut set: HashSet<Address> = calls.keys().copied().collect();
        if number >= READ_PRECOMPILE_RANGE_FROM {
            let highest = highest.map_or(READ_PRECOMPILE_DEFAULT_HIGHEST, |a| u16::from_be_bytes([a[18], a[19]]));
            set.extend((READ_PRECOMPILE_FIRST..=highest).map(low_address));
        }
        Self { set, calls }
    }

    pub fn contains(&self, address: &Address) -> bool {
        self.set.contains(address)
    }

    pub fn addresses(&self) -> impl Iterator<Item = &Address> {
        self.set.iter()
    }

    /// The answer to a call of `address` with `input` and the callee frame's gas `gas`: the last
    /// recorded pair with exactly that input and gas limit.
    pub fn answer(&self, address: &Address, input: &[u8], gas: u64) -> Answer {
        let found = self
            .calls
            .get(address)
            .and_then(|calls| calls.iter().rev().find(|((i, g), _)| *g == gas && i.as_ref() == input));
        match found.map(|(_, r)| r) {
            Some(CallResult::Ok { gas_used, output }) if *gas_used <= gas => {
                Answer::Ok { gas_used: *gas_used, output: output.clone() }
            }
            Some(CallResult::UnexpectedError) => Answer::Unexpected,
            // more gas than the frame has, out of gas, an error, or no recorded call
            _ => Answer::Fail,
        }
    }
}

/// V2's price multipliers of the built-in precompiles.
pub fn v2_multiplier(address: &Address) -> Option<u64> {
    let low = u16::from_be_bytes([address[18], address[19]]);
    if address[..18].iter().any(|b| *b != 0) {
        return None;
    }
    match low {
        0x01 => Some(5),
        0x05..=0x09 => Some(10),
        0x0a => Some(40),
        _ => None,
    }
}

/// The built-in precompiles under `rules`: Cancun's, and from V2 Osaka's MODEXP (priced then
/// multiplied, as the others repriced).
pub fn builtins(rules: Rules) -> Precompiles<BaseEvmTypes> {
    match rules {
        Rules::V1 => Precompiles::base(SpecId::CANCUN),
        Rules::V2 => {
            let mut map = Precompiles::<BaseEvmTypes>::base(SpecId::CANCUN).as_map().clone();
            map.extend([MODEXP_OSAKA()]);
            Precompiles::new(std::borrow::Cow::Owned(map))
        }
    }
}

/// A block's precompiles.
pub struct HyperPrecompiles {
    builtins: Precompiles<BaseEvmTypes>,
    rules: Rules,
    read: Arc<ReadPrecompiles>,
}

impl std::fmt::Debug for HyperPrecompiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyperPrecompiles").field("rules", &self.rules).finish_non_exhaustive()
    }
}

impl HyperPrecompiles {
    pub fn new(network: &Network, number: u64, read: Arc<ReadPrecompiles>) -> Self {
        let rules = network.rules(number);
        Self { builtins: builtins(rules), rules, read }
    }

    fn fail(gas: &mut GasTracker) -> Result<PrecompileOutput, PrecompileError> {
        gas.spend_all();
        Err(PrecompileError::Halt(PrecompileHalt::OutOfGas))
    }
}

/// A read precompile answered `UnexpectedError`: the block can't be replayed.
#[derive(Debug, thiserror::Error)]
#[error("a read precompile's recorded answer is UnexpectedError: the block can't be replayed")]
pub struct UnexpectedReadError;

impl PrecompileProvider<BaseEvmTypes> for HyperPrecompiles {
    fn addresses(&self) -> Vec<Address> {
        let mut out = self.builtins.addresses();
        out.extend(self.read.addresses().copied());
        out
    }

    fn warm_addresses(&self, warm: &mut PrewarmSet) {
        self.builtins.warm_addresses(warm);
        for a in self.read.addresses() {
            warm.warm(a);
        }
    }

    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        let mut ids = self.builtins.precompile_ids();
        ids.extend(self.read.addresses().map(|a| (*a, PrecompileId::Custom("hyperliquid read precompile".into()))));
        ids
    }

    fn contains(&self, address: &Address) -> bool {
        self.builtins.contains(address) || self.read.contains(address)
    }

    fn move_precompiles(&mut self, moves: &[(Address, Address)]) -> Result<(), MovePrecompileError> {
        self.builtins.move_precompiles(moves)
    }

    fn execute(
        &mut self,
        evm: &mut evm2::Evm<'_, BaseEvmTypes>,
        message: &Message<BaseEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<Result<PrecompileOutput, PrecompileError>> {
        let target = message.call_target;
        if self.read.contains(&target) {
            let input = evm.message_input(message).to_vec();
            return Some(match self.read.answer(&target, &input, gas.remaining()) {
                Answer::Ok { gas_used, output } => match gas.spend(gas_used) {
                    Ok(()) => Ok(PrecompileOutput::new(output)),
                    Err(_) => Self::fail(gas),
                },
                Answer::Fail => Self::fail(gas),
                Answer::Unexpected => Err(PrecompileError::fatal(UnexpectedReadError)),
            });
        }
        match (self.rules, v2_multiplier(&target)) {
            (Rules::V2, Some(m)) if self.builtins.contains(&target) => {
                // the precompile as Cancun (Osaka for MODEXP) runs it, then priced m times over
                let available = gas.remaining();
                let mut probe = GasTracker::new(available);
                let result = self.builtins.execute(evm, message, &mut probe)?;
                Some(match result {
                    Ok(output) => {
                        let price = (available - probe.remaining()).saturating_mul(m);
                        if price > available {
                            Self::fail(gas)
                        } else {
                            gas.spend(price).map(|()| output).or_else(|_| Self::fail(gas))
                        }
                    }
                    Err(e) if e.is_fatal() => Err(e),
                    Err(_) => Self::fail(gas),
                })
            }
            _ => self.builtins.execute(evm, message, gas),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::*;

    type Group = (Address, Vec<((Bytes, u64), CallResult)>);

    fn record_with(calls: Vec<Group>, highest: Option<Address>) -> BlockRecord {
        BlockRecord {
            hash: Default::default(),
            header: Default::default(),
            transactions: Vec::new(),
            receipts: Vec::new(),
            system_txs: Vec::new(),
            precompile_calls: calls.into_iter().collect(),
            highest_precompile_address: highest,
        }
    }

    #[test]
    fn the_set_follows_the_record_and_the_range_rule() {
        let spot = address!("0000000000000000000000000000000000000805");
        let r = record_with(vec![(spot, vec![])], None);
        // below 8,197,684 only recorded addresses
        let s = ReadPrecompiles::for_block(READ_PRECOMPILE_RANGE_FROM - 1, &r);
        assert!(s.contains(&spot) && !s.contains(&low_address(0x0800)));
        // from it, 0x800 through the default 0x80D, or the record's highest
        let s = ReadPrecompiles::for_block(READ_PRECOMPILE_RANGE_FROM, &r);
        assert!(s.contains(&low_address(0x0800)) && s.contains(&low_address(0x080d)) && !s.contains(&low_address(0x080e)));
        let r = record_with(vec![], Some(low_address(0x0814)));
        let s = ReadPrecompiles::for_block(READ_PRECOMPILE_RANGE_FROM, &r);
        assert!(s.contains(&low_address(0x0814)) && !s.contains(&low_address(0x0815)));
    }

    #[test]
    fn answers_match_input_and_gas_exactly() {
        // a mainnet call: 0x805 with a 32-byte input and 62,052 gas
        let spot = address!("0000000000000000000000000000000000000805");
        let input = Bytes::from(alloy_primitives::hex!("0000000000000000000000009cb5d169115b4e9e0358dfc54ceebbd0abd3cda2"));
        let output = Bytes::from(vec![0u8; 128]);
        let r = record_with(
            vec![(
                spot,
                vec![
                    ((input.clone(), 62_052), CallResult::Ok { gas_used: 6_280, output: output.clone() }),
                    ((input.clone(), 1_000), CallResult::Ok { gas_used: 6_280, output: output.clone() }),
                    ((Bytes::new(), 5), CallResult::UnexpectedError),
                ],
            )],
            None,
        );
        let s = ReadPrecompiles::for_block(69_059_028, &r);
        assert_eq!(s.answer(&spot, &input, 62_052), Answer::Ok { gas_used: 6_280, output });
        assert_eq!(s.answer(&spot, &input, 62_053), Answer::Fail, "another gas limit isn't the recorded call");
        assert_eq!(s.answer(&spot, &input, 1_000), Answer::Fail, "more gas used than the frame has");
        assert_eq!(s.answer(&spot, &[], 5), Answer::Unexpected);
        assert_eq!(s.answer(&low_address(0x0806), &input, 62_052), Answer::Fail, "an address with no group");
    }

    #[test]
    fn v2_multiplies_these_builtins() {
        assert_eq!(v2_multiplier(&low_address(0x01)), Some(5));
        for a in 0x05..=0x09 {
            assert_eq!(v2_multiplier(&low_address(a)), Some(10));
        }
        assert_eq!(v2_multiplier(&low_address(0x0a)), Some(40));
        for a in [0x02, 0x03, 0x04, 0x0800] {
            assert_eq!(v2_multiplier(&low_address(a)), None);
        }
    }
}
