//! Post-exec (SDM) execution (megarpc: ported to evm2).
//!
//! Lagoon's post-exec transactions (type `0x7D`) carry a block's SDM gas refunds: per transaction,
//! gas the sequencer refunds after execution. A block's payload is verified as upstream verifies
//! it: each refund is subtracted from the transaction's gas used, and the fees for the refunded
//! gas move back from the fee recipients to the sender ([`PostExecAdjustment`]).
//!
//! Producing refunds runs a refund policy during execution. Upstream's default policy
//! (`NullRefundPolicy`) refunds nothing, and it is the only policy here: a producing block
//! accumulates no entries, so it carries no post-exec transaction. Upstream's pluggable policies
//! (revm inspectors) are not ported.

use alloy_primitives::{Address, U256};
use evm2::evm::AccountInfo;
use op_alloy::consensus::{PostExecPayload, SDMGasEntry};
use reth_evm::BlockExecutionError;
use std::{format, string::String, vec::Vec};

/// Canonical post-exec execution mode of a block (upstream's `PostExecMode`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PostExecMode {
    /// Execute with legacy gas accounting.
    #[default]
    Disabled,
    /// Produce canonical post-exec refunds locally and append them to the block later.
    Produce,
    /// Verify canonical gas accounting using a post-exec payload embedded in the block.
    Verify(PostExecPayload),
    /// Reject the block in pre-execution, so the engine classifies it as invalid.
    ///
    /// Callers must run `BlockExecutor::apply_pre_execution_changes` before executing
    /// transactions. This variant is rejected there; `finish()` is not a substitute for
    /// pre-execution validation.
    Invalid(String),
}

impl PostExecMode {
    /// Returns whether the block produces its post-exec refunds locally.
    pub const fn is_producing(&self) -> bool {
        matches!(self, Self::Produce)
    }
}

impl From<bool> for PostExecMode {
    /// `true` opts into local post-exec production; `false` disables it.
    fn from(produce: bool) -> Self {
        if produce { Self::Produce } else { Self::Disabled }
    }
}

/// Balance patch that reconciles fee distribution with the post-refund gas used.
///
/// The EVM has already paid fees out based on `evm_gas_used`, so just lowering `gas_used` in the
/// receipt isn't enough — the sender, beneficiary, base-fee recipient, and operator-fee recipient
/// all need their balances rolled back to match the canonical gas. This struct carries the
/// per-recipient debits, plus the matching credit to the sender (which equals their sum).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PostExecAdjustment {
    /// Refund amount subtracted from `evm_gas_used` to produce `canonical_gas_used`.
    pub refund: u64,
    /// Wei to credit back to the sender (sum of the three recipient deltas below).
    pub sender_balance_delta: U256,
    /// Wei to debit from the block beneficiary — priority-fee share of the refund.
    pub beneficiary_balance_delta: U256,
    /// Wei to debit from the base-fee recipient — base-fee share of the refund.
    pub base_fee_balance_delta: U256,
    /// Wei to debit from the operator-fee recipient — operator-fee share of the refund
    /// (post-Isthmus).
    pub operator_fee_balance_delta: U256,
    /// The accounts the patch changes still to be committed after the transaction: each with its
    /// information after the transaction and after the patch (`None` once EIP-161 clears an
    /// account the patch leaves empty). megarpc: the executor patches the transaction's detached
    /// state, as upstream patches revm's; only an account the transaction created or destroyed,
    /// whose flags evm2 cannot carry through a patch, is left here.
    pub(crate) settlement: Vec<(Address, AccountInfo, Option<AccountInfo>)>,
}

/// Read access to a transaction's pre-refund EVM gas usage.
///
/// Lets block builders read `evm_gas_used` through the executor's transaction result to
/// self-limit a block against the block gas limit.
pub trait PreRefundGasUsed {
    /// Gas used by EVM execution, before any post-exec (SDM) refund.
    fn evm_gas_used(&self) -> u64;
}

/// Extension trait for block executors that collect post-exec payload entries.
pub trait PostExecExecutorExt {
    /// Returns the accumulated post-exec entries for the current block without clearing them.
    fn post_exec_entries(&self) -> &[SDMGasEntry];

    /// Take the accumulated post-exec entries for the current block.
    fn take_post_exec_entries(&mut self) -> Vec<SDMGasEntry>;

    /// Resumes the block at transaction index `first_tx_index`, after a prefix that another
    /// executor ran. See [`crate::OpBlockExecutor::resume_at_tx_index`].
    ///
    /// # Errors
    ///
    /// Returns the payload-level errors that pre-execution would have raised.
    fn resume_at_tx_index(&mut self, first_tx_index: u64) -> Result<(), BlockExecutionError>;
}

/// Per-block post-exec state carried by [`crate::OpBlockExecutor`].
#[derive(Debug)]
pub enum PostExecState {
    /// Execute with legacy gas accounting.
    Disabled,
    /// Produce canonical post-exec refunds locally and append them to the block later.
    Producing {
        /// Accumulated per-tx refunds for post-exec tx assembly.
        entries: Vec<SDMGasEntry>,
    },
    /// Reject the block before executing any transactions.
    Invalid {
        /// Parser failure.
        reason: String,
    },
    /// Verify canonical gas accounting using a post-exec payload embedded in the block.
    Verifying {
        /// Decoded post-exec payload being verified. Entries are strictly ordered by transaction
        /// index, so verification can consume them with a cursor instead of allocating a map.
        payload: PostExecPayload,
        /// Offset of the next unconsumed payload entry.
        next_entry: usize,
        /// Invalid verifier payload reason, if any.
        invalid_reason: Option<String>,
        /// Whether the block's synthetic post-exec transaction has been seen during execution.
        saw_post_exec_tx: bool,
    },
}

/// Checks the version-1 canonical form of a verifier payload's refund entries: non-empty, no zero
/// refunds, and tx indices strictly increasing. Returns the first violation.
fn validate_verifier_entries(entries: &[SDMGasEntry]) -> Result<(), String> {
    if entries.is_empty() {
        return Err(String::from("empty post-exec payload gas refund entries"));
    }

    let mut previous_index = None;
    for entry in entries {
        if entry.gas_refund == 0 {
            return Err(format!("zero post-exec payload refund for tx index {}", entry.index));
        }
        match previous_index {
            Some(previous) if entry.index == previous => {
                return Err(format!(
                    "duplicate post-exec payload entry for tx index {}",
                    entry.index
                ));
            }
            Some(previous) if entry.index < previous => {
                return Err(format!(
                    "post-exec payload entries not strictly increasing: tx index {} follows {}",
                    entry.index, previous,
                ));
            }
            _ => {}
        }
        previous_index = Some(entry.index);
    }

    Ok(())
}

impl PostExecState {
    pub(crate) fn new(mode: PostExecMode) -> Self {
        match mode {
            PostExecMode::Disabled => Self::Disabled,
            PostExecMode::Produce => Self::Producing { entries: Vec::new() },
            PostExecMode::Verify(payload) => {
                let invalid_reason = validate_verifier_entries(&payload.gas_refund_entries).err();
                Self::Verifying { payload, next_entry: 0, invalid_reason, saw_post_exec_tx: false }
            }
            PostExecMode::Invalid(reason) => Self::Invalid { reason },
        }
    }

    pub(crate) const fn is_producing(&self) -> bool {
        matches!(self, Self::Producing { .. })
    }

    pub(crate) const fn is_verifying(&self) -> bool {
        matches!(self, Self::Verifying { .. })
    }

    pub(crate) const fn invalid_reason(&self) -> Option<&str> {
        match self {
            Self::Invalid { reason } | Self::Verifying { invalid_reason: Some(reason), .. } => {
                Some(reason.as_str())
            }
            _ => None,
        }
    }

    pub(crate) fn verify_block_number(&self, block_number: u64) -> Option<String> {
        match self {
            Self::Verifying { payload, .. } if payload.block_number != block_number => {
                Some(format!(
                    "payload block number {} does not match block number {}",
                    payload.block_number, block_number,
                ))
            }
            _ => None,
        }
    }

    pub(crate) const fn produced_entries(&self) -> &[SDMGasEntry] {
        match self {
            Self::Producing { entries } => entries.as_slice(),
            _ => &[],
        }
    }

    pub(crate) const fn produced_entries_mut(&mut self) -> Option<&mut Vec<SDMGasEntry>> {
        match self {
            Self::Producing { entries } => Some(entries),
            _ => None,
        }
    }

    pub(crate) fn take_entries(&mut self) -> Vec<SDMGasEntry> {
        match self {
            Self::Producing { entries } => core::mem::take(entries),
            _ => Vec::new(),
        }
    }

    pub(crate) fn verifier_refund(&self, tx_index: u64) -> Option<u64> {
        match self {
            Self::Verifying { payload, next_entry, .. } => payload
                .gas_refund_entries
                .get(*next_entry)
                .filter(|entry| entry.index == tx_index)
                .map(|entry| entry.gas_refund),
            _ => None,
        }
    }

    pub(crate) fn consume_verifier_entry(&mut self, tx_index: u64) {
        if let Self::Verifying { payload, next_entry, .. } = self {
            if payload
                .gas_refund_entries
                .get(*next_entry)
                .is_some_and(|entry| entry.index == tx_index)
            {
                *next_entry += 1;
            }
        }
    }

    pub(crate) fn verify_post_exec_tx(
        &mut self,
        tx_index: u64,
        payload: &PostExecPayload,
    ) -> Result<(), String> {
        match self {
            Self::Verifying { payload: expected, saw_post_exec_tx, .. } => {
                if *saw_post_exec_tx {
                    return Err(format!("duplicate post-exec tx at index {tx_index}"));
                }
                if payload != expected {
                    return Err(format!("post-exec tx payload mismatch at index {tx_index}"));
                }
                *saw_post_exec_tx = true;
                Ok(())
            }
            Self::Producing { .. } => Ok(()),
            Self::Disabled => Err(format!(
                "unexpected post-exec tx at index {tx_index}: SDM not active for this block"
            )),
            Self::Invalid { reason } => Err(reason.clone()),
        }
    }

    /// Moves the verifier cursor past the entries for transactions `[0, first_tx_index)`, which a
    /// resumed executor never runs.
    pub(crate) fn skip_verifier_entries_before(&mut self, first_tx_index: u64) {
        if let Self::Verifying { payload, next_entry, .. } = self {
            *next_entry =
                payload.gas_refund_entries.partition_point(|entry| entry.index < first_tx_index);
        }
    }

    pub(crate) fn remaining_verifier_indexes(&self) -> Vec<u64> {
        match self {
            Self::Verifying { payload, next_entry, .. } => {
                payload.gas_refund_entries[*next_entry..].iter().map(|entry| entry.index).collect()
            }
            _ => Vec::new(),
        }
    }

    /// Whether a `Verify` block claims a post-exec payload yet never carried the trailing `0x7D`.
    ///
    /// Per-tx settlement drains the verifier entries as the refunded txs commit, so an absent
    /// `0x7D` is invisible to the unconsumed-entries check — only this flag proves the producer
    /// actually committed the claimed refunds on-chain.
    pub(crate) const fn missing_post_exec_tx(&self) -> bool {
        matches!(self, Self::Verifying { saw_post_exec_tx: false, .. })
    }
}
