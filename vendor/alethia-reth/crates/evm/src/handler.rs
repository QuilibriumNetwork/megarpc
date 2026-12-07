//! Taiko EVM handler logic for fee distribution and anchor-aware validation.
//!
//! Taiko runs evm2's Ethereum transaction handlers with [`TaikoTxHandlerHooks`]:
//!
//! - The anchor transaction buys no gas: its sender's balance is neither checked nor charged
//!   upfront, and unused gas is not reimbursed.
//! - The base fee is never burned. With the authoritative anchor context, `base_fee_share_pctg`
//!   percent of every non-anchor transaction's base fee goes to the coinbase and the rest to the
//!   network treasury. Tips go to the coinbase, the anchor's included.
use alloy_consensus::{Transaction, TxEip1559, TxEip2930, TxLegacy, transaction::TxEip4844Variant};
use alloy_primitives::{Address, TxKind, U256};
use evm2::{
    EvmFeatures, SpecId, TxResult,
    ethereum::{self, LazyTxEip7702, TxEnvelope, eip1559, eip2930, eip4844, eip7702, legacy},
    evm::handler::{GasSettlement, TxHandlerHooks},
    registry::{HandlerResult, TxRegistry, TxRequest, handler},
};
use tracing::debug;

use crate::{
    alloy::TAIKO_GOLDEN_TOUCH_ADDRESS,
    evm::{TaikoEvm, TaikoEvmExtraExecutionCtx, TaikoEvmTypes},
    spec::TaikoSpecId,
};

/// Returns the Taiko transaction registry for `spec`: evm2's Ethereum handlers for the types
/// `spec`'s Ethereum rules enable, run with [`TaikoTxHandlerHooks`].
pub fn taiko_tx_registry(spec: TaikoSpecId) -> TxRegistry<TaikoEvmTypes, TxResult<TaikoEvmTypes>> {
    macro_rules! taiko_handler {
        ($module:ident, $tx:ty) => {
            handler(
                |req: &mut TxRequest<'_, '_, TaikoEvmTypes, $tx>| {
                    begin_transaction(req)?;
                    $module::prepare_with_hooks::<TaikoEvmTypes, TaikoTxHandlerHooks>(req)
                },
                $module::execute_prepared::<TaikoEvmTypes, TaikoTxHandlerHooks>,
            )
        };
    }

    let spec_id = spec.into_eth_spec();
    let mut registry = TxRegistry::new().with_handler(0, TxEnvelope::as_legacy, taiko_handler!(legacy, TxLegacy));
    if spec_id.enables(SpecId::BERLIN) {
        registry.register(1, TxEnvelope::as_eip2930, taiko_handler!(eip2930, TxEip2930));
    }
    if spec_id.enables(SpecId::LONDON) {
        registry.register(2, TxEnvelope::as_eip1559, taiko_handler!(eip1559, TxEip1559));
    }
    if spec_id.enables(SpecId::CANCUN) {
        registry.register(3, TxEnvelope::as_eip4844, taiko_handler!(eip4844, TxEip4844Variant));
    }
    if spec_id.enables(SpecId::PRAGUE) {
        registry.register(4, TxEnvelope::as_eip7702, taiko_handler!(eip7702, LazyTxEip7702));
    }
    registry
}

/// Handler hooks implementing Taiko's anchor and base-fee rules on top of evm2's Ethereum
/// handlers.
#[derive(Clone, Copy, Debug, Default)]
pub struct TaikoTxHandlerHooks;

impl TxHandlerHooks<TaikoEvmTypes> for TaikoTxHandlerHooks {
    /// Deducts the upfront gas cost, except for the anchor transaction, whose balance
    /// [`begin_transaction`] lifted for the pre-execution checks and which buys no gas: its
    /// balance is restored instead.
    fn before_execution(
        host: &mut TaikoEvm<'_>,
        _envelope: &TxEnvelope,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        if let Some(balance) = host.ext_mut().anchor_balance.take() {
            host.state_mut().account(&caller)?.set_balance(balance);
            return Ok(());
        }
        ethereum::charge_upfront(host, caller, upfront_fee)
    }

    /// Settles the transaction with Taiko's fee rules, see [`settle_transaction`].
    fn settle_transaction(
        host: &mut TaikoEvm<'_>,
        envelope: &TxEnvelope,
        gas: GasSettlement<TaikoEvmTypes>,
    ) -> HandlerResult<TxResult<TaikoEvmTypes>> {
        settle_transaction(host, envelope, gas)
    }
}

/// Prepares the EVM for a transaction, before evm2's Ethereum handler validates it.
///
/// Discards in-flight zk gas when the EVM resets it per transaction, derives the anchor context
/// for replay-style execution, and lifts the anchor sender's balance so that the handler's
/// balance check passes. [`TaikoTxHandlerHooks::before_execution`] restores the balance once the
/// checks are done, so the anchor's balance is neither checked nor charged. A transaction that
/// fails validation in between discards its state, the lifted balance included.
fn begin_transaction<Tx>(req: &mut TxRequest<'_, '_, TaikoEvmTypes, Tx>) -> HandlerResult<()> {
    let caller = req.tx.signer();
    let (nonce, kind) = (req.envelope.nonce(), req.envelope.kind());
    let host: &mut TaikoEvm<'_> = req.host;

    let ext = host.ext_mut();
    ext.anchor_balance = None;
    // RPC callers that reuse one EVM (`eth_estimateGas`'s repeated runs of one transaction,
    // `eth_callBundle`'s and the intra-block replay helpers' transaction sequences) never
    // commit the meter, so without a reset the in-flight zk gas of previous runs accumulates
    // and eventually trips the block budget. The block executor disables this and manages the
    // per-transaction bracket itself; `eth_simulateV1` and consensus paths reach the meter
    // through the block executor.
    if ext.reset_zk_gas_per_transact
        && let Some(meter) = ext.zk_gas_meter.as_mut()
    {
        meter.reset_transaction();
    }
    maybe_derive_anchor_execution_ctx(host, caller, kind)?;

    let chain_id = host.version().chain_id;
    let block_number = host.block().number;
    if is_anchor_transaction(host.ext().extra_execution_ctx(), caller, nonce, kind, chain_id) {
        debug!(target: "taiko_evm", "Anchor transaction detected, disabling balance check, sender account: {:?} nonce: {:?} at block: {:?}", caller, nonce, block_number);
        let balance = {
            let mut account = host.state_mut().account(&caller)?;
            let balance = account.balance();
            account.set_balance(U256::MAX);
            balance
        };
        host.ext_mut().anchor_balance = Some(balance);
    } else {
        debug!(target: "taiko_evm", "Anchor transaction not detected, balance check enabled, sender account: {:?} nonce: {:?} at block: {:?}", caller, nonce, block_number);
    }
    Ok(())
}

/// Derives and installs the anchor execution context from database state when no
/// authoritative context is present and the incoming transaction is anchor-shaped
/// (golden touch calling the network treasury).
///
/// Block execution installs the context through the anchor pre-execution step before any
/// transaction runs, so this only fires on replay-style paths (`debug_trace*`, `trace_*`
/// and the `eth_call` family) that execute block transactions without the block executor.
/// Without a context those paths fail the anchor's balance check, which is what made every
/// trace of a real block error with `insufficient funds`.
///
/// The golden-touch nonce is snapshotted on first derivation and the context is kept for
/// the EVM's lifetime, mirroring the per-block snapshot the pre-execution step takes: a crafted
/// golden-touch transaction later in the block does not match the snapshot nonce and keeps
/// consensus semantics (normal balance check).
///
/// That protection is per EVM instance. Tracing helpers that create a fresh EVM per
/// transaction (`debug_traceBlock*`, and the target EVM of `debug_traceTransaction`)
/// re-derive from the already-advanced database nonce, so a deliberately crafted
/// golden-touch -> treasury transaction placed after the anchor is still wrongly exempted
/// in those traces while consensus charges it fees. Real anchors are unaffected in every
/// topology because the anchor pre-execution step commits no state. Closing that gap needs
/// the block-start nonce carried through the EVM environment; see
/// `fresh_replay_evm_still_exempts_crafted_golden_touch_tx_after_anchor`.
fn maybe_derive_anchor_execution_ctx(host: &mut TaikoEvm<'_>, caller: Address, kind: TxKind) -> HandlerResult<()> {
    let ext = host.ext();
    if !ext.derive_anchor_ctx || ext.extra_execution_ctx.is_some() {
        return Ok(());
    }
    let golden_touch = Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS);
    if caller != golden_touch || kind != TxKind::Call(get_treasury_address(host.version().chain_id)) {
        return Ok(());
    }
    let nonce = host.read_account_info(&golden_touch)?.map_or(0, |account| account.nonce);
    host.ext_mut().extra_execution_ctx = Some(TaikoEvmExtraExecutionCtx::derived(golden_touch, nonce));
    Ok(())
}

/// Returns whether a transaction from `caller` at `nonce` to `kind` is the block's anchor
/// transaction under `ctx`.
fn is_anchor_transaction(
    ctx: Option<&TaikoEvmExtraExecutionCtx>,
    caller: Address,
    nonce: u64,
    kind: TxKind,
    chain_id: u64,
) -> bool {
    ctx.is_some_and(|ctx| {
        ctx.anchor_caller_address() == caller
            && ctx.anchor_caller_nonce() == nonce
            && kind.to() == Some(&get_treasury_address(chain_id))
    })
}

/// Finalizes the transaction's gas, reimburses the caller for unused gas, transfers the tips to
/// the block beneficiary, and shares the base fee income between the coinbase and the network
/// treasury.
///
/// The anchor transaction is not reimbursed and shares no base fee income. Sharing requires the
/// authoritative context installed by the anchor pre-execution step: a context derived for
/// replay-style execution carries no basefee-share percentage (it comes from block extra data),
/// so redistribution stays disabled there, matching pre-existing replay behavior. Without any
/// context (simulations such as `eth_call`), the base fee income goes to nobody.
fn settle_transaction(
    host: &mut TaikoEvm<'_>,
    envelope: &TxEnvelope,
    settlement: GasSettlement<TaikoEvmTypes>,
) -> HandlerResult<TxResult<TaikoEvmTypes>> {
    let caller = settlement.caller;
    let gas_price = settlement.gas_price;
    let gas_limit = settlement.gas_limit;
    let result = ethereum::finalize_gas(host, settlement)?;
    if !host.feature(EvmFeatures::FEE_CHARGE) {
        return Ok(result);
    }

    let gas_used = result.tx_gas_used();
    let tx_nonce = envelope.nonce();
    let chain_id = host.version().chain_id;
    let block_number = host.block().number;
    let beneficiary = host.block().beneficiary;
    let basefee = host.block().basefee;
    let extra_execution_ctx = host.ext().extra_execution_ctx.clone();
    let is_anchor = is_anchor_transaction(extra_execution_ctx.as_ref(), caller, tx_nonce, envelope.kind(), chain_id);

    // Return balance of not spend gas.
    if is_anchor {
        debug!(
            target: "taiko_evm",
            "Anchor transaction detected, no reimbursement, sender account: {:?} nonce: {:?}",
            caller,
            tx_nonce
        );
    } else {
        let gas_remaining = gas_limit.saturating_sub(gas_used);
        debug!(
            target: "taiko_evm",
            "Reimbursing caller, sender account: {:?} nonce: {:?}, gas remaining: {}",
            caller,
            tx_nonce,
            gas_remaining
        );
        host.state_mut().account(&caller)?.add_balance(U256::from(gas_remaining) * gas_price);
    }

    // Reward beneficiary.
    let coinbase_gas_price = gas_price.saturating_sub(basefee);
    host.state_mut().account(&beneficiary)?.add_balance(coinbase_gas_price * U256::from(gas_used));

    // If the extra execution context is provided, which means we are building an L2 block,
    // we share the base fee income with the coinbase and treasury.
    if let Some(ctx) = extra_execution_ctx {
        debug!(
            target: "taiko_evm", "Rewarding beneficiary, sender account: {:?} nonce: {:?} at block: {:?}",
            caller, tx_nonce, block_number
        );

        if !is_anchor {
            if ctx.is_from_anchor_system_call() {
                // Total base fee income.
                let total_fee = basefee.saturating_mul(U256::from(gas_used));

                // Share the base fee income with the coinbase and treasury.
                let fee_coinbase = total_fee.saturating_mul(U256::from(ctx.base_fee_share_pctg())) / U256::from(100u64);
                let fee_treasury = total_fee.saturating_sub(fee_coinbase);

                host.state_mut().account(&beneficiary)?.add_balance(fee_coinbase);
                host.state_mut().account(&get_treasury_address(chain_id))?.add_balance(fee_treasury);

                debug!(
                    target: "taiko_evm",
                    "Share basefee with coinbase: {} and treasury: {}, share percentage: {} at block: {:?}",
                    fee_coinbase, fee_treasury, ctx.base_fee_share_pctg(), block_number
                );
            }
        } else {
            // If the transaction is an anchor transaction, we do not share the base fee income.
            debug!(
                target: "taiko_evm", "Anchor transaction detected, no reward, sender account: {:?} nonce: {:?} at block: {:?}",
                caller, tx_nonce, block_number
            );
        }
    }

    Ok(result)
}

// Re-export from primitives so downstream consumers can use the lighter crate.
pub use alethia_reth_primitives::addresses::get_treasury_address;
