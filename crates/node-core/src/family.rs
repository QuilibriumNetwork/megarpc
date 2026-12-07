//! What megarpc needs to know about a chain family beyond reth's node types.

use std::sync::Arc;

use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, B256, U256};
use megarpc_index::attribution::FamilyAttribution;
use megarpc_types::{ChainId, FeeChange, SystemCredit};
use reth_primitives_traits::{NodePrimitives, RecoveredBlock};

/// The signed transaction type of a family.
pub type TxOf<F> = <<F as Family>::Primitives as NodePrimitives>::SignedTx;

/// A chain family: its node primitives and the rules that turn its executed
/// blocks into megarpc's chain-neutral model.
pub trait Family: Send + Sync + 'static {
    type Primitives: NodePrimitives;

    fn chain_id(&self) -> ChainId;

    /// Blob gas pricing in force at `timestamp`, or `None` before blobs.
    fn blob_params(&self, timestamp: u64) -> Option<BlobParams>;

    /// Native currency minted to the sender before the transaction runs
    /// (OP-stack deposits).
    fn mint(&self, _tx: &TxOf<Self>) -> Option<U256> {
        None
    }

    /// The base fee a block's transactions paid: its header's, except where the chain prices a
    /// block outside its header (the Avalanche C-Chain from Helicon).
    fn base_fee(&self, header: &HeaderOf<Self>) -> Option<u64> {
        alloy_consensus::BlockHeader::base_fee_per_gas(header)
    }

    /// Who the block's transaction fees go to: its header's beneficiary, except on chains
    /// that name it elsewhere (Polygon's Bor, whose headers' coinbase is zero: its signer, or a
    /// configured recipient).
    fn fee_recipient(&self, header: &HeaderOf<Self>) -> Address {
        alloy_consensus::BlockHeader::beneficiary(header)
    }

    /// Whether the sender of the block's `index`th transaction pays for its
    /// gas from its balance (not an OP deposit, not Taiko's anchor).
    fn pays_gas(&self, _index: usize, _from: Address, _tx: &TxOf<Self>) -> bool {
        true
    }

    /// The chain's native balance changes outside transactions (fee
    /// recipients, rewards, withdrawals), used to reconcile each block.
    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>>;

    /// The native balance changes each of the block's transactions makes
    /// besides its value, gas fee and mint, one entry per transaction
    /// (OP stack: the L1 data fee and the operator fee, and SDM refund
    /// settlements), or nothing when no transaction makes any.
    fn extra_fees(&self, _block: &RecoveredBlock<BlockOf<Self>>, _receipts: &[ReceiptOf<Self>]) -> Vec<Vec<FeeChange>> {
        Vec::new()
    }

    /// Transactions the chain's system makes in the block that its body doesn't carry, with
    /// their logs, to index after the block's own (Polygon's state syncs before Madhugiri, whose
    /// logs Bor keeps in a receipt of their own). Their indexes are assigned after the block's.
    fn system_txs(&self, _block: &RecoveredBlock<BlockOf<Self>>) -> Vec<megarpc_types::ExecutedTx> {
        Vec::new()
    }

    /// Native credits the block's system calls will make after its
    /// transactions, asked of `state`, the state the transactions left.
    /// Nothing is committed. (Gnosis's block reward contract says whom to
    /// mint xDAI to; the credits reconcile those mints.)
    fn system_credits(
        &self,
        _header: &HeaderOf<Self>,
        _state: &mut dyn evm2::evm::DynDatabase,
    ) -> Result<Vec<SystemCredit>, String> {
        Ok(Vec::new())
    }

    /// The block's transaction, if any, whose execution the chain defers to the block's end
    /// (BSC's system transactions, which run after the users' and the fees' move): the value
    /// the block's end moves between contracts is traced as its internal transfers.
    fn deferred_tx(&self, _block: &RecoveredBlock<BlockOf<Self>>) -> Option<usize> {
        None
    }

    /// Rewrites a log before the indexer reads it, for an event the chain emits in place of the
    /// standard one (Mantle's BVM_ETH deposit mint, a `Mint` with no `Transfer`, is read as a
    /// `Transfer` from the zero address). Its index stays.
    fn map_log(&self, _log: &mut megarpc_types::LogEntry) {}

    /// Gives the family the node's state, before the indexer reads any block, for rules that need
    /// what no block carries (Mantle's token ratio, in the GasPriceOracle's storage).
    fn attach_state(&self, _state: Arc<dyn StateReader>) {}
}

/// The node's state after a block, by the block's hash.
pub trait StateReader: Send + Sync {
    /// A storage slot of `address` in the state after block `block_hash` (zero if unset).
    fn storage(&self, block_hash: B256, address: Address, slot: U256) -> Result<U256, String>;
}

/// A [`StateReader`] over a node's provider.
#[derive(Clone, Debug)]
pub struct ProviderState<P>(pub P);

impl<P> StateReader for ProviderState<P>
where
    P: reth_storage_api::StateProviderFactory + Send + Sync,
{
    fn storage(&self, block_hash: B256, address: Address, slot: U256) -> Result<U256, String> {
        let state = self.0.state_by_block_hash(block_hash).map_err(|e| e.to_string())?;
        let value = state.storage(address, B256::from(slot)).map_err(|e| e.to_string())?;
        Ok(value.unwrap_or_default())
    }
}

/// The block header type of a family.
pub type HeaderOf<F> = <<F as Family>::Primitives as NodePrimitives>::BlockHeader;

/// The block type of a family.
pub type BlockOf<F> = <<F as Family>::Primitives as NodePrimitives>::Block;

/// The receipt type of a family.
pub type ReceiptOf<F> = <<F as Family>::Primitives as NodePrimitives>::Receipt;
