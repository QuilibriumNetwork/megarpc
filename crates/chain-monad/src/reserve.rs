//! Monad's reserve balance (`category/execution/monad/reserve_balance.cpp`, from FOUR): consensus
//! includes transactions before they execute, so it budgets each sender's fees against a reserve
//! no transaction may spend. A successful transaction that leaves an account without code (or one
//! delegated by EIP-7702) below its reserve — min(10 MON, its balance before the transaction; for
//! the sender, less the transaction's fees) — fails instead, its changes rolled back but its fee
//! paid. A sender may dip into its reserve only if it isn't delegated and neither it nor an
//! authority equal to it appeared in the parent's or grandparent's block, or earlier in this one.
//! From NINE (MIP-4) contracts can ask whether the transaction has dipped so far
//! (`dippedIntoReserve()` at 0x1001).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, U256, address, uint};
use evm2::evm::JournalEntry;
use evm2::interpreter::{GasTracker, Message, MessageKind};
use evm2::precompiles::{PrecompileError, PrecompileHalt};

use crate::chainspec::Revision;
use crate::evm::MonadEvmTypes;
use crate::staking::STAKING_CA;

/// The reserve balance contract (MIP-4).
pub const RESERVE_BALANCE_CA: Address = address!("0000000000000000000000000000000000001001");

/// The most an account keeps in reserve (`monad_default_max_reserve_balance_mon`: 10 MON).
pub const MAX_RESERVE: U256 = uint!(10_000_000_000_000_000_000_U256);

/// Who sent and authorized in a block and the two before it (`ChainContext`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainContext {
    /// This block's transactions' senders, and each one's authorities (`None` for an
    /// authorization whose signature doesn't recover).
    pub senders: Vec<Address>,
    pub authorities: Vec<Vec<Option<Address>>>,
    /// Every sender and authority of this block, its parent's and its grandparent's.
    pub this_block: HashSet<Address>,
    pub parent: Arc<HashSet<Address>>,
    pub grandparent: Arc<HashSet<Address>>,
}

/// A block's senders and authorities, as one set.
pub fn block_set(senders: &[Address], authorities: &[Vec<Option<Address>>]) -> HashSet<Address> {
    senders.iter().copied().chain(authorities.iter().flatten().flatten().copied()).collect()
}

impl ChainContext {
    pub fn new(
        senders: Vec<Address>,
        authorities: Vec<Vec<Option<Address>>>,
        parent: Arc<HashSet<Address>>,
        grandparent: Arc<HashSet<Address>>,
    ) -> Self {
        let this_block = block_set(&senders, &authorities);
        Self { senders, authorities, this_block, parent, grandparent }
    }

    /// Whether transaction `i`'s sender may dip into its reserve (`can_sender_dip_into_reserve`).
    pub fn can_sender_dip(&self, sender: &Address, i: usize, delegated: bool) -> bool {
        if delegated || self.grandparent.contains(sender) || self.parent.contains(sender) {
            return false;
        }
        if self.this_block.contains(sender) {
            for j in 0..=i.min(self.senders.len().saturating_sub(1)) {
                if j < i && self.senders.get(j) == Some(sender) {
                    return false;
                }
                if self.authorities.get(j).is_some_and(|a| a.contains(&Some(*sender))) {
                    return false;
                }
            }
        }
        true
    }
}

/// Whether code is an EIP-7702 delegation.
fn is_delegated(code: &[u8]) -> bool {
    code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00])
}

fn state_error(e: impl std::fmt::Display) -> String {
    format!("state: {e}")
}

/// Whether the running transaction has dipped into a reserve (`dipped_into_reserve`): its sender
/// and every account whose balance it changed, against their balances before it.
pub fn dipped(evm: &mut evm2::Evm<'_, MonadEvmTypes>, sender: &Address, gas_fees: U256) -> Result<bool, String> {
    let rules = evm.block().ext.revision.rules();
    // Each account's value before the transaction: its first journal entry's.
    let mut before: BTreeMap<Address, Option<evm2::evm::AccountInfo>> = BTreeMap::new();
    for entry in evm.state().journal() {
        if let JournalEntry::AccountChange { address, previous, .. } = entry {
            before.entry(*address).or_insert_with(|| previous.clone());
        }
    }
    if !before.contains_key(sender) {
        let info = evm.state_mut().account_info_untracked(sender).map_err(state_error)?;
        before.insert(*sender, info);
    }
    let ctx = evm.ext().ctx.clone();
    let index = evm.ext().tx_index;
    for (address, original) in before {
        if address == STAKING_CA {
            continue;
        }
        let original_balance = original.as_ref().map_or(U256::ZERO, |a| a.balance);
        let original_code_hash = original.as_ref().map_or(alloy_primitives::KECCAK256_EMPTY, |a| a.code_hash);
        let (balance, code_hash, destructed, created) = {
            let account = evm.state_mut().account(&address).map_err(state_error)?;
            (account.balance(), account.code_hash(), account.is_destructed(), account.is_created())
        };
        let effective_code_hash = if rules.reserve_uses_recent_code_hash { code_hash } else { original_code_hash };
        let mut delegated = false;
        if effective_code_hash != alloy_primitives::KECCAK256_EMPTY && effective_code_hash != B256::ZERO {
            let code = if effective_code_hash == code_hash {
                evm.state_mut().code_untracked(&address).map_err(state_error)?
            } else {
                evm2::evm::Database::get_code_by_hash(evm.state_mut().overlay_db_mut(), &effective_code_hash)
                    .map_err(state_error)?
            };
            delegated = is_delegated(code.original_bytes().as_ref());
            if !delegated {
                continue;
            }
        } else if rules.reserve_skips_init_selfdestruct && destructed && created {
            continue;
        }
        let reserve = MAX_RESERVE.min(original_balance);
        let threshold =
            if address == *sender { (gas_fees <= reserve).then(|| reserve - gas_fees) } else { Some(reserve) };
        if threshold.is_none_or(|t| balance < t) {
            if address == *sender {
                if !ctx.can_sender_dip(sender, index, delegated) {
                    return Ok(true);
                }
            } else {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// `dippedIntoReserve()` (MIP-4): a plain `CALL` only (else rejected, taking all the gas), 100
/// gas, and whether the transaction has dipped so far.
pub fn precompile(
    evm: &mut evm2::Evm<'_, MonadEvmTypes>,
    message: &Message<MonadEvmTypes>,
    gas: &mut GasTracker,
) -> Result<evm2::evm::precompile::PrecompileOutput, PrecompileError> {
    const COST: u64 = 100;
    const DIPPED_INTO_RESERVE: [u8; 4] = [0x3a, 0x61, 0x58, 0x4e];
    let plain_call =
        message.kind == MessageKind::Call && !message.caller_is_static && message.code_address == message.destination;
    if !plain_call {
        gas.spend_all();
        return Err(PrecompileError::Halt(PrecompileHalt::Other(Cow::Borrowed("reserve balance: rejected"))));
    }
    gas.spend(COST).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
    let input = evm.message_input(message).to_vec();
    let revert = |gas: &mut GasTracker, reason: &str| {
        gas.spend_all();
        Err(PrecompileError::Revert(Bytes::from(reason.as_bytes().to_vec())))
    };
    if input.len() < 4 || input[..4] != DIPPED_INTO_RESERVE {
        return revert(gas, "method not supported");
    }
    if !message.value.is_zero() {
        return revert(gas, "value is nonzero");
    }
    if input.len() != 4 {
        return revert(gas, "input is invalid");
    }
    let (sender, gas_fees) = (evm.ext().tx_sender, evm.ext().tx_gas_fees);
    let dipped = dipped(evm, &sender, gas_fees).map_err(|e| PrecompileError::Fatal(e.into()))?;
    let mut word = [0u8; 32];
    word[31] = u8::from(dipped);
    Ok(evm2::evm::precompile::PrecompileOutput::new(Bytes::from(word.to_vec())))
}

/// Whether reserve checks run at `revision`.
pub fn active(revision: Revision) -> bool {
    revision >= Revision::Four
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sender_seen_recently_cannot_dip() {
        let (a, b, c) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        let parent = Arc::new(HashSet::from([c]));
        let ctx = ChainContext::new(vec![a, b, a], vec![vec![], vec![Some(a)], vec![]], parent, Arc::default());
        assert!(ctx.can_sender_dip(&a, 0, false));
        assert!(!ctx.can_sender_dip(&a, 2, false)); // sent at 0, authorized at 1
        assert!(ctx.can_sender_dip(&b, 1, false));
        assert!(!ctx.can_sender_dip(&b, 1, true)); // delegated
        assert!(!ctx.can_sender_dip(&c, 0, false)); // in the parent block
    }
}
