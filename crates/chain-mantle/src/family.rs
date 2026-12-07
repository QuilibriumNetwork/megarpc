//! What megarpc's indexer needs to know about Mantle's blocks: OP's ([`megarpc_chain_op`]'s
//! attribution), with Mantle's fees and BVM_ETH.
//!
//! - MNT is native. A transaction's gas fee goes to the coinbase (its tip) and the base fee vault,
//!   as on OP; before Arsia that is all it pays, since its L1 cost is charged as gas (see
//!   [`crate::evm::handler`]).
//! - From Arsia a transaction also pays its L1 cost (Fjord's, times the token ratio) to the L1 fee
//!   vault and its operator fee (Jovian's multiplier) to the operator fee vault. The L1 info comes
//!   from the block's L1 info deposit (Arsia's selector, Jovian's layout); the token ratio, which
//!   no deposit carries, from the GasPriceOracle's storage in the node's state (node-core's
//!   [`megarpc_node_core::StateReader`]): the parent block's, and for transactions after a call to
//!   the oracle, the block's own.
//! - Before Everest a meta transaction's sponsor pays its percent of the gas ([`meta_tx_fees`]):
//!   the indexer charges the sender the whole fee, and the sponsor's share moves back to it.
//! - Deposits mint MNT to their sender and buy no gas. ETH is BVM_ETH, an ERC-20 whose deposit mint
//!   logs only `Mint(address indexed, uint256)` (no `Transfer`): [`MantleFamily`]'s
//!   `map_log` reads it as a `Transfer` from the zero address. BVM_ETH's own `mint` always reverts
//!   and its `burn` logs a `Transfer` to zero, so every other move already logs a `Transfer`.

use std::sync::{Arc, OnceLock};

use alloy_consensus::{BlockHeader, Transaction, TxReceipt};
use alloy_eips::Encodable2718;
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, B256, I256, U256};
use megarpc_index::attribution::FamilyAttribution;
use megarpc_node_core::{BlockOf, Family, ReceiptOf, StateReader, TxOf};
use megarpc_types::{ChainId, FeeChange, LogEntry};
use op_alloy::consensus::OpTransaction;
use op_revm::constants::{L1_FEE_RECIPIENT, OPERATOR_FEE_RECIPIENT};
use reth_primitives_traits::RecoveredBlock;

use crate::evm::bvm_eth::{BVM_ETH, MINT_TOPIC, TRANSFER_TOPIC};
use crate::evm::l1::{GAS_ORACLE_CONTRACT, MantleL1Info, TOKEN_RATIO_SLOT};
use crate::evm::spec::MantleSpec;
use crate::node::MantlePrimitives;

/// Arsia's L1 info deposit selector (`setL1BlockValuesArsia()`).
pub const ARSIA_L1_INFO_SELECTOR: [u8; 4] = [0x49, 0xe7, 0x23, 0x83];
/// Arsia's L1 info calldata: Jovian's layout.
pub const ARSIA_L1_INFO_LEN: usize = 178;

/// The L1 info an Arsia block's deposit sets: its L1 base fee, blob base fee and scalars, and its
/// operator fee parameters.
pub fn arsia_l1_info(calldata: &[u8]) -> Option<MantleL1Info> {
    if calldata.len() != ARSIA_L1_INFO_LEN || calldata[..4] != ARSIA_L1_INFO_SELECTOR {
        return None;
    }
    let word = |from: usize, to: usize| U256::from_be_slice(&calldata[from..to]);
    let mut info = MantleL1Info::default();
    info.op.l1_base_fee_scalar = word(4, 8);
    info.op.l1_blob_base_fee_scalar = Some(word(8, 12));
    info.op.l1_base_fee = word(36, 68);
    info.op.l1_blob_base_fee = Some(word(68, 100));
    info.op.operator_fee_scalar = Some(word(164, 168));
    info.op.operator_fee_constant = Some(word(168, 176));
    Some(info)
}

/// The L1 cost and operator fee each transaction of an Arsia block paid, as balance changes, with
/// `ratio_before` the ratio in force at the block's start and `ratio_after` after it. One entry
/// per transaction; nothing for deposits or a block before Arsia.
pub fn mantle_extra_fees<Tx>(
    chain_id: u64,
    block: &RecoveredBlock<alloy_consensus::Block<Tx>>,
    receipts: &[impl TxReceipt],
    ratio_before: U256,
    ratio_after: impl FnOnce() -> Result<U256, String>,
) -> Result<Vec<Vec<FeeChange>>, String>
where
    Tx: Transaction + Encodable2718 + OpTransaction + reth_primitives_traits::SignedTransaction,
{
    if !MantleSpec::for_chain_at(chain_id, block.header().timestamp()).is_arsia() {
        return Ok(Vec::new());
    }
    let Some(first) = block.body().transactions.first() else { return Ok(Vec::new()) };
    let Some(mut info) = arsia_l1_info(first.input()) else {
        return Err(format!("block {}'s first transaction isn't Arsia's L1 info deposit", block.header().number()));
    };
    info.token_ratio = ratio_before;
    let mut ratio_after = Some(ratio_after);
    let mut cumulative_before = 0;
    let mut fees = Vec::with_capacity(receipts.len());
    for (tx, receipt) in block.transactions_recovered().zip(receipts) {
        let cumulative = receipt.cumulative_gas_used();
        let gas_used = cumulative.saturating_sub(cumulative_before);
        cumulative_before = cumulative;
        if tx.is_deposit() {
            fees.push(Vec::new());
            continue;
        }
        let encoded = tx.encoded_2718();
        info.clear_tx_l1_cost();
        let l1_fee = info.l1_cost(&encoded, true);
        let operator_fee = info.operator_fee_charge(&encoded, U256::from(gas_used));
        fees.push(fee_moves(tx.signer(), l1_fee, operator_fee));
        // A call to the oracle may set a new ratio, which later transactions pay with. (Two such
        // calls in a block would leave the ratio between them unknown here; the reconcile check
        // flags any difference.)
        if tx.to() == Some(GAS_ORACLE_CONTRACT)
            && let Some(after) = ratio_after.take()
        {
            info.token_ratio = after()?;
        }
    }
    Ok(fees)
}

/// What each meta transaction's sponsor paid of its gas before Everest, as balance changes: the
/// sponsor's percent of the gas bought at the limit less its percent of the refund, from the
/// sponsor to the sender (whom the indexer charges the whole fee). One entry per transaction;
/// nothing for a block without meta transactions.
pub fn meta_tx_fees<Tx>(
    chain_id: u64,
    block: &RecoveredBlock<alloy_consensus::Block<Tx>>,
    receipts: &[impl TxReceipt],
) -> Vec<Vec<FeeChange>>
where
    Tx: Transaction + reth_primitives_traits::SignedTransaction,
{
    let header = block.header();
    let schedule = crate::evm::spec::MantleSchedule::of(chain_id);
    if crate::evm::MetaTxRules::at(schedule, header.timestamp()).disabled {
        return Vec::new();
    }
    let basefee = header.base_fee_per_gas();
    let mut cumulative_before = 0;
    let mut any = false;
    let mut fees = Vec::with_capacity(receipts.len());
    for (tx, receipt) in block.transactions_recovered().zip(receipts) {
        let cumulative = receipt.cumulative_gas_used();
        let gas_used = cumulative.saturating_sub(cumulative_before);
        cumulative_before = cumulative;
        let params = (tx.ty() == alloy_consensus::TxType::Eip1559 as u8)
            .then(|| crate::evm::meta_tx::decode(tx.input()).ok().flatten())
            .flatten();
        let Some(params) = params.filter(|p| p.gas_fee_sponsor != tx.signer()) else {
            fees.push(Vec::new());
            continue;
        };
        let price = U256::from(tx.effective_gas_price(basefee));
        let split = |gas: u64| crate::evm::meta_tx::split(params.sponsor_percent, U256::from(gas) * price).0;
        let net = split(tx.gas_limit()).saturating_sub(split(tx.gas_limit().saturating_sub(gas_used)));
        any |= !net.is_zero();
        fees.push(vec![
            FeeChange { address: tx.signer(), delta: I256::from_raw(net) },
            FeeChange { address: params.gas_fee_sponsor, delta: -I256::from_raw(net) },
        ]);
    }
    if any { fees } else { Vec::new() }
}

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

/// BVM_ETH's deposit mint, `Mint(to, value)`, as the `Transfer(0, to, value)` the indexer reads.
pub fn map_bvm_eth_mint(log: &mut LogEntry) {
    if log.address == BVM_ETH && log.topics.len() == 2 && log.topics[0] == MINT_TOPIC {
        log.topics = vec![TRANSFER_TOPIC, B256::ZERO, log.topics[1]];
    }
}

/// Mantle's rules for the indexer.
pub struct MantleFamily {
    chain_id: u64,
    state: OnceLock<Arc<dyn StateReader>>,
    attribution: Arc<megarpc_chain_op::OpAttribution>,
}

impl MantleFamily {
    pub fn new(chain_id: u64) -> Self {
        Self { chain_id, state: OnceLock::new(), attribution: Arc::new(megarpc_chain_op::OpAttribution) }
    }

    /// The token ratio in the state after block `block_hash`.
    fn token_ratio(&self, block_hash: B256) -> Result<U256, String> {
        let state = self.state.get().ok_or("the node's state isn't attached")?;
        state.storage(block_hash, GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT)
    }
}

impl Family for MantleFamily {
    type Primitives = MantlePrimitives;

    fn chain_id(&self) -> ChainId {
        ChainId::evm(self.chain_id)
    }

    fn blob_params(&self, _timestamp: u64) -> Option<BlobParams> {
        // (OP's: no blob transactions)
        None
    }

    fn mint(&self, tx: &TxOf<Self>) -> Option<U256> {
        OpTransaction::as_deposit(tx).and_then(|deposit| (!deposit.mint.is_zero()).then_some(deposit.mint))
    }

    fn pays_gas(&self, _index: usize, _from: Address, tx: &TxOf<Self>) -> bool {
        !tx.is_deposit()
    }

    fn attribution(&self) -> Option<Arc<dyn FamilyAttribution>> {
        Some(self.attribution.clone())
    }

    /// From Arsia, the L1 cost and operator fee (a block whose ratio can't be read gets none, and
    /// its reconcile check reports the difference); before Everest, meta transactions' sponsors.
    fn extra_fees(&self, block: &RecoveredBlock<BlockOf<Self>>, receipts: &[ReceiptOf<Self>]) -> Vec<Vec<FeeChange>> {
        if !MantleSpec::for_chain_at(self.chain_id, block.header().timestamp()).is_arsia() {
            return meta_tx_fees(self.chain_id, block, receipts);
        }
        let header = block.header();
        let fees = self.token_ratio(header.parent_hash()).and_then(|before| {
            mantle_extra_fees(self.chain_id, block, receipts, before, || self.token_ratio(block.hash()))
        });
        match fees {
            Ok(fees) if fees.iter().all(Vec::is_empty) => Vec::new(),
            Ok(fees) => fees,
            Err(error) => {
                tracing::warn!(block = header.number(), %error, "no Mantle fees for the block");
                Vec::new()
            }
        }
    }

    fn map_log(&self, log: &mut LogEntry) {
        map_bvm_eth_mint(log);
    }

    fn attach_state(&self, state: Arc<dyn StateReader>) {
        let _ = self.state.set(state);
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, address};

    use super::*;

    #[test]
    fn bvm_eth_mints_read_as_transfers_from_zero() {
        let to = address!("0x00000000000000000000000000000000000000a1");
        let mut log = LogEntry {
            index: 3,
            address: BVM_ETH,
            topics: vec![MINT_TOPIC, to.into_word()],
            data: Bytes::from(U256::from(7).to_be_bytes::<32>().to_vec()),
        };
        map_bvm_eth_mint(&mut log);
        assert_eq!(log.topics, vec![TRANSFER_TOPIC, B256::ZERO, to.into_word()]);
        assert_eq!(log.index, 3);
        // another contract's Mint stays
        let mut other = LogEntry { address: GAS_ORACLE_CONTRACT, topics: vec![MINT_TOPIC, to.into_word()], ..log.clone() };
        map_bvm_eth_mint(&mut other);
        assert_eq!(other.topics[0], MINT_TOPIC);
    }

    /// Arsia's layout: Jovian's offsets after Arsia's selector.
    #[test]
    fn arsias_l1_info_decodes() {
        let mut calldata = vec![0u8; ARSIA_L1_INFO_LEN];
        calldata[..4].copy_from_slice(&ARSIA_L1_INFO_SELECTOR);
        calldata[4..8].copy_from_slice(&0x000a6fe0u32.to_be_bytes());
        calldata[36..68].copy_from_slice(&U256::from(5_000_000_000u64).to_be_bytes::<32>());
        calldata[164..168].copy_from_slice(&7u32.to_be_bytes());
        calldata[168..176].copy_from_slice(&9u64.to_be_bytes());
        let info = arsia_l1_info(&calldata).unwrap();
        assert_eq!(info.op.l1_base_fee_scalar, U256::from(0x000a6fe0));
        assert_eq!(info.op.l1_base_fee, U256::from(5_000_000_000u64));
        assert_eq!(info.op.operator_fee_scalar, Some(U256::from(7)));
        assert_eq!(info.op.operator_fee_constant, Some(U256::from(9)));
        assert!(arsia_l1_info(&calldata[..177]).is_none());
    }
}
