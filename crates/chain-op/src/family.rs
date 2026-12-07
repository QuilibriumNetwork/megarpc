//! What megarpc's indexer needs to know about OP Stack blocks.
//!
//! An OP transaction pays, besides its gas, an L1 data fee and (from Isthmus) an operator fee,
//! each to its own vault; its gas fee is split between the block's coinbase (the priority fee)
//! and the base fee vault. Deposits buy no gas: they mint native currency to their sender. From
//! Lagoon, a block's post-exec (SDM) payload refunds gas, and the transaction's settlement moves
//! the refunded fees back to the sender; the receipts already carry the refunded gas.

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_consensus::{BlockHeader, Transaction, TxReceipt};
use alloy_eips::Encodable2718;
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, I256, U256};
use megarpc_index::attribution::FamilyAttribution;
use megarpc_index::native::add;
use megarpc_node_core::{BlockOf, Family, ReceiptOf, TxOf};
use megarpc_types::{ChainId, ExecutedBlock, FeeChange};
use op_alloy_consensus::OpTransaction;
use op_revm::constants::{BASE_FEE_RECIPIENT, L1_FEE_RECIPIENT, OPERATOR_FEE_RECIPIENT};
use op_revm::{L1BlockInfo, OpSpecId};
use reth_chainspec::EthChainSpec;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_evm::{extract_l1_info, revm_spec_by_timestamp_after_bedrock};
use reth_optimism_primitives::OpPrimitives;
use reth_primitives_traits::{BlockBody, RecoveredBlock};

/// Where an OP transaction's gas fee goes: its priority fee to the block's coinbase (the
/// sequencer fee vault) and its base fee to the base fee vault. Nothing is burned.
#[derive(Clone, Debug, Default)]
pub struct OpAttribution;

impl FamilyAttribution for OpAttribution {
    fn system_changes(&self, block: &ExecutedBlock) -> BTreeMap<Address, I256> {
        let mut changes = BTreeMap::new();
        let header = &block.header;
        let base_fee = header.base_fee.unwrap_or_default();
        for tx in &block.txs {
            let Some(price) = tx.effective_gas_price else { continue };
            let gas = U256::from(tx.gas_used);
            add(&mut changes, header.coinbase, I256::from_raw(price.saturating_sub(base_fee) * gas));
            add(&mut changes, BASE_FEE_RECIPIENT, I256::from_raw(base_fee * gas));
        }
        changes
    }
}

/// The L1 block info a block's transactions are charged with, as the EVM reads it from the L1
/// block predeploy: from the block's L1 info deposit (its first transaction, which sets the
/// predeploy), with the fields an older L1 info format leaves unset as the EVM finds them in
/// storage on a fork's activation block (zero Ecotone scalars, so the Bedrock cost function with
/// a zero scalar; zero operator fee parameters).
pub fn l1_block_info(body: &impl BlockBody<Transaction: Transaction>, spec: OpSpecId) -> Option<L1BlockInfo> {
    let mut info = extract_l1_info(body).ok()?;
    if spec.is_enabled_in(OpSpecId::ECOTONE) && info.l1_blob_base_fee_scalar.is_none() {
        info.l1_base_fee_scalar = U256::ZERO;
        info.l1_blob_base_fee = Some(U256::ZERO);
        info.l1_blob_base_fee_scalar = Some(U256::ZERO);
        info.empty_ecotone_scalars = true;
    }
    if spec.is_enabled_in(OpSpecId::ISTHMUS) {
        info.operator_fee_scalar.get_or_insert(U256::ZERO);
        info.operator_fee_constant.get_or_insert(U256::ZERO);
    }
    Some(info)
}

/// The L1 data fee and operator fee each transaction of a block paid, as balance changes: the
/// sender pays them, the L1 fee vault and the operator fee vault receive them. One entry per
/// transaction; nothing for deposits and post-exec transactions.
///
/// The operator fee charged for the gas limit, less its refund for the unused gas, is the fee for
/// the gas used, which the vault receives. From Lagoon, a refunded transaction's settlement gives
/// the sender back the operator fee of its SDM-refunded gas, and takes it back from the vault, so
/// both sides come to the fee for the canonical gas the receipt reports; the gas fee is settled
/// the same way, so a receipt's gas is all the attribution needs.
pub fn op_extra_fees<Tx>(
    spec: &OpChainSpec,
    block: &RecoveredBlock<alloy_consensus::Block<Tx>>,
    receipts: &[impl TxReceipt],
) -> Vec<Vec<FeeChange>>
where
    Tx: Transaction + Encodable2718 + OpTransaction + reth_primitives_traits::SignedTransaction,
{
    let op_spec = revm_spec_by_timestamp_after_bedrock(spec, block.header().timestamp());
    let Some(mut info) = l1_block_info(block.body(), op_spec) else {
        // Genesis has no L1 info deposit, and so no fees.
        return Vec::new();
    };

    let mut cumulative_before = 0;
    block
        .transactions_recovered()
        .zip(receipts)
        .map(|(tx, receipt)| {
            let cumulative = receipt.cumulative_gas_used();
            let gas_used = cumulative.saturating_sub(cumulative_before);
            cumulative_before = cumulative;
            if tx.is_deposit() || tx.as_post_exec().is_some() {
                return Vec::new();
            }
            let encoded = tx.encoded_2718();
            info.clear_tx_l1_cost();
            let l1_fee = info.calculate_tx_l1_cost(&encoded, op_spec);
            let operator_fee = info.operator_fee_charge(&encoded, U256::from(gas_used), op_spec);
            fee_moves(tx.signer(), l1_fee, operator_fee)
        })
        .collect()
}

/// The balance changes of a transaction's L1 data fee and operator fee: from `sender` to the
/// vaults. Zero amounts are left out.
fn fee_moves(sender: Address, l1_fee: U256, operator_fee: U256) -> Vec<FeeChange> {
    let mut moves = Vec::new();
    let total = l1_fee + operator_fee;
    if !total.is_zero() {
        moves.push(FeeChange { address: sender, delta: -I256::from_raw(total) });
    }
    if !l1_fee.is_zero() {
        moves.push(FeeChange { address: L1_FEE_RECIPIENT, delta: I256::from_raw(l1_fee) });
    }
    if !operator_fee.is_zero() {
        moves.push(FeeChange { address: OPERATOR_FEE_RECIPIENT, delta: I256::from_raw(operator_fee) });
    }
    moves
}

/// The OP Stack family's rules for one chain spec.
pub struct OpFamily {
    spec: Arc<OpChainSpec>,
    attribution: Arc<OpAttribution>,
}

impl OpFamily {
    pub fn new(spec: Arc<OpChainSpec>) -> Self {
        Self { spec, attribution: Arc::new(OpAttribution) }
    }
}

impl Family for OpFamily {
    type Primitives = OpPrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.spec.chain().id())
    }

    fn blob_params(&self, _timestamp: u64) -> Option<BlobParams> {
        // OP has no blob transactions.
        None
    }

    /// A deposit mints its `mint` to its sender before it runs, even when it fails.
    fn mint(&self, tx: &TxOf<Self>) -> Option<U256> {
        tx.as_deposit().and_then(|deposit| (deposit.mint > 0).then(|| U256::from(deposit.mint)))
    }

    /// Deposits buy no gas, nor does a block's post-exec (SDM) transaction, which only carries
    /// the block's refunds.
    fn pays_gas(&self, _index: usize, _from: Address, tx: &TxOf<Self>) -> bool {
        !tx.is_deposit() && tx.as_post_exec().is_none()
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }

    fn extra_fees(&self, block: &RecoveredBlock<BlockOf<Self>>, receipts: &[ReceiptOf<Self>]) -> Vec<Vec<FeeChange>> {
        op_extra_fees(&self.spec, block, receipts)
    }
}
