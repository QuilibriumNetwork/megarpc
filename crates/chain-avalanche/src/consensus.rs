//! What megarpc checks of C-Chain blocks. Snowman decides which blocks are accepted (megarpc only
//! executes those, [`crate::driver`]); the node checks that each block is the one its header and
//! ext data commit to, and that executing it gives what the header says:
//!
//! - before execution: the parent link, the transactions root, no ommers or withdrawals, and the
//!   ext data hash (before Apricot Phase 1, the fixed hash for the height, with a zero header
//!   field);
//! - after execution, before Helicon: the gas used, receipts root and logs bloom;
//! - from Helicon a header's receipts root and bloom cover the receipts of the blocks it settles,
//!   checked once their receipts are at hand (the node keeps the last ones it executed), and its
//!   gas used is the worst case, unchecked. The settled blocks' gas times are checked by the
//!   executor ([`crate::clocks`]).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use alloy_consensus::proofs::calculate_receipt_root;
use alloy_consensus::{BlockHeader, TxReceipt};
use alloy_primitives::{B256, Bloom, Bytes, keccak256};
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom, TransactionRoot};
use reth_ethereum_primitives::Receipt;
use reth_execution_types::BlockExecutionResult;
use reth_primitives_traits::{GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

use crate::chainspec::{AvalancheChain, Fork};
use crate::header::AvalancheHeader;
use crate::primitives::{AvalancheBlock, AvalancheBlockBody, AvalanchePrimitives};
use crate::spec::AvalancheChainSpec;

/// A C-Chain rule a block breaks.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct CChainRule(pub String);

fn invalid(why: impl Into<String>) -> ConsensusError {
    ConsensusError::other(CChainRule(why.into()))
}

/// The ext data hash a block's header must carry, and the hash its data must have.
pub fn check_ext_data(chain: &AvalancheChain, header: &AvalancheHeader) -> Result<(), String> {
    let data_hash = keccak256(alloy_rlp::encode(&header.ext_data));
    let number = header.inner.number;
    if number > 0 && chain.is_active(Fork::ApricotPhase1, header.inner.timestamp) {
        if data_hash != header.ext.ext_data_hash {
            return Err(format!(
                "block {number}'s ext data hashes to {data_hash}, its header says {}",
                header.ext.ext_data_hash
            ));
        }
        return Ok(());
    }
    let want = chain.fixed_ext_data_hash(number).unwrap_or_else(|| keccak256(alloy_rlp::encode(Bytes::new())));
    if data_hash != want {
        return Err(format!("block {number}'s ext data hashes to {data_hash}, not its fixed {want}"));
    }
    if !header.ext.ext_data_hash.is_zero() {
        return Err(format!("block {number}'s header commits to ext data before Apricot Phase 1"));
    }
    Ok(())
}

/// Receipts of the last blocks executed, by height, with the height each settled (its own
/// before Helicon).
#[derive(Debug, Default)]
struct Recent {
    receipts: BTreeMap<u64, Vec<Receipt>>,
    settled: BTreeMap<u64, u64>,
}

/// How many executed blocks' receipts the node keeps for settlement checks (headers settle
/// blocks a few seconds old).
const RECENT: u64 = 256;

/// The C-Chain's consensus checks.
#[derive(Debug)]
pub struct AvalancheConsensus {
    spec: Arc<AvalancheChainSpec>,
    recent: Mutex<Recent>,
}

impl AvalancheConsensus {
    pub fn new(spec: Arc<AvalancheChainSpec>) -> Self {
        Self { spec, recent: Mutex::new(Recent::default()) }
    }

    fn chain(&self) -> &AvalancheChain {
        &self.spec.avalanche
    }

    /// Keeps the block's receipts and the height it settled; returns the range of heights its
    /// header's receipts cover (after its parent's settled height), when its parent is recorded.
    fn record(&self, header: &AvalancheHeader, receipts: Option<&[Receipt]>) -> Option<(u64, u64)> {
        let number = header.inner.number;
        let settled = header.settled();
        let to = if settled.is_self() { number } else { settled.height };
        let mut recent = self.recent.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(receipts) = receipts {
            recent.receipts.insert(number, receipts.to_vec());
        }
        recent.settled.insert(number, to);
        let floor = number.saturating_sub(RECENT);
        recent.receipts = recent.receipts.split_off(&floor);
        recent.settled = recent.settled.split_off(&floor);
        let from = *number.checked_sub(1).and_then(|parent| recent.settled.get(&parent))?;
        Some((from, to))
    }

    /// Checks a Helicon header's receipts root and bloom against the receipts of the blocks it
    /// settles, once they're all at hand.
    fn check_settled_receipts(&self, header: &AvalancheHeader, receipts: &[Receipt]) -> Result<(), ConsensusError> {
        let number = header.inner.number;
        let Some((from, to)) = self.record(header, Some(receipts)) else { return Ok(()) };
        if to < from {
            return Err(invalid(format!("block {number} settles block {to}, before its parent's {from}")));
        }
        let recent = self.recent.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut settled_receipts = Vec::new();
        for height in from + 1..=to {
            let Some(r) = recent.receipts.get(&height) else { return Ok(()) };
            settled_receipts.extend(r.iter().map(TxReceipt::with_bloom_ref));
        }
        let root = calculate_receipt_root(&settled_receipts);
        if root != header.inner.receipts_root {
            return Err(ConsensusError::BodyReceiptRootDiff(
                GotExpected { got: root, expected: header.inner.receipts_root }.into(),
            ));
        }
        let bloom = settled_receipts.iter().fold(Bloom::ZERO, |b, r| b | r.bloom_ref());
        if bloom != header.inner.logs_bloom {
            return Err(ConsensusError::BodyBloomLogDiff(
                GotExpected { got: bloom, expected: header.inner.logs_bloom }.into(),
            ));
        }
        Ok(())
    }
}

impl HeaderValidator<AvalancheHeader> for AvalancheConsensus {
    fn validate_header(&self, header: &SealedHeader<AvalancheHeader>) -> Result<(), ConsensusError> {
        let h = &header.header().inner;
        if h.ommers_hash != alloy_consensus::EMPTY_OMMER_ROOT_HASH {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        if !self.chain().is_active(Fork::Helicon, h.timestamp) && h.gas_used > h.gas_limit {
            return Err(ConsensusError::HeaderGasUsedExceedsGasLimit { gas_used: h.gas_used, gas_limit: h.gas_limit });
        }
        Ok(())
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<AvalancheHeader>,
        parent: &SealedHeader<AvalancheHeader>,
    ) -> Result<(), ConsensusError> {
        if header.parent_hash() != parent.hash() {
            return Err(ConsensusError::ParentHashMismatch(
                GotExpected { got: header.parent_hash(), expected: parent.hash() }.into(),
            ));
        }
        if header.number() != parent.number() + 1 {
            return Err(ConsensusError::ParentBlockNumberMismatch {
                parent_block_number: parent.number(),
                block_number: header.number(),
            });
        }
        if header.header().time_ms() < parent.header().time_ms() {
            return Err(ConsensusError::TimestampIsInPast {
                parent_timestamp: parent.timestamp(),
                timestamp: header.timestamp(),
            });
        }
        Ok(())
    }
}

impl Consensus<AvalancheBlock> for AvalancheConsensus {
    fn validate_body_against_header(
        &self,
        body: &AvalancheBlockBody,
        header: &SealedHeader<AvalancheHeader>,
    ) -> Result<(), ConsensusError> {
        if !body.ommers.is_empty() {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        if body.withdrawals.is_some() {
            return Err(ConsensusError::WithdrawalsRootUnexpected);
        }
        let got = reth_primitives_traits::BlockBody::calculate_tx_root(body);
        let expected = header.transactions_root();
        if got != expected {
            return Err(ConsensusError::BodyTransactionRootDiff(GotExpected { got, expected }.into()));
        }
        Ok(())
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<AvalancheBlock>) -> Result<(), ConsensusError> {
        self.validate_block_pre_execution_with_tx_root(block, None)
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<AvalancheBlock>,
        transaction_root: Option<TransactionRoot>,
    ) -> Result<(), ConsensusError> {
        if block.body().withdrawals.is_some() {
            return Err(ConsensusError::WithdrawalsRootUnexpected);
        }
        if !block.body().ommers.is_empty() {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }
        let expected = block.header().transactions_root();
        let got =
            transaction_root.unwrap_or_else(|| reth_primitives_traits::BlockBody::calculate_tx_root(block.body()));
        if got != expected {
            return Err(ConsensusError::BodyTransactionRootDiff(GotExpected { got, expected }.into()));
        }
        check_ext_data(self.chain(), block.header()).map_err(invalid)
    }
}

impl FullConsensus<AvalanchePrimitives> for AvalancheConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<AvalancheBlock>,
        result: &BlockExecutionResult<Receipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        _block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        let header = block.header();
        if self.chain().is_active(Fork::Helicon, header.inner.timestamp) {
            return self.check_settled_receipts(header, &result.receipts);
        }
        // Before Helicon each block settles itself (a Helicon header covers only blocks after
        // its parent's settled one, so no pre-Helicon receipts are needed).
        self.record(header, None);
        if header.gas_used() != result.gas_used {
            return Err(ConsensusError::BlockGasUsed {
                gas: GotExpected { got: result.gas_used, expected: header.gas_used() },
                gas_spent_by_tx: reth_primitives_traits::receipt::gas_spent_by_transactions(&result.receipts),
            });
        }
        match receipt_root_bloom {
            Some((root, bloom)) => {
                if root != header.receipts_root() {
                    return Err(ConsensusError::BodyReceiptRootDiff(
                        GotExpected { got: root, expected: header.receipts_root() }.into(),
                    ));
                }
                if bloom != header.logs_bloom() {
                    return Err(ConsensusError::BodyBloomLogDiff(
                        GotExpected { got: bloom, expected: header.logs_bloom() }.into(),
                    ));
                }
                Ok(())
            }
            None => {
                reth_ethereum_consensus::verify_receipts(header.receipts_root(), header.logs_bloom(), &result.receipts)
            }
        }
    }
}
