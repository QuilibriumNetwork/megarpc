//! Handler related to Optimism chain.
//!
//! megarpc: upstream overrides revm's `Handler` steps; on evm2 the same rules are transaction
//! handlers. Non-deposit transactions run evm2's Ethereum handlers with [`OpTxHandlerHooks`]:
//!
//! - before execution, the L1 data fee and (from Isthmus) the operator fee for the gas limit are
//!   deducted from the sender with the upfront gas, and the sender must afford them on top of the
//!   maximum gas cost and the value (upstream's `validate_against_state_and_deduct_caller`);
//! - at settlement, after evm2's Ethereum refund, reimbursement and tip, the unused gas's
//!   operator fee is refunded to the sender, and the L1 data fee, the base fee and the operator
//!   fee are paid to their vaults instead of being burned (upstream's `reimburse_caller` and
//!   `reward_beneficiary`).
//!
//! Deposits ([`TxDeposit`]) have their own handler ([`execute_deposit`]), which follows
//! upstream's deposit arms: the mint, no gas bought and no fees, no Ethereum validation beyond the
//! intrinsic gas, the Bedrock gas rules, and from Regolith a failed deposit that keeps only its
//! nonce bump and mint.
//!
//! The L1 block info is read from the L1 block predeploy by the block's first non-deposit
//! transaction (upstream's lazy `L1BlockInfo::try_fetch`).

use crate::{
    L1BlockInfo, OpSpecId,
    constants::{BASE_FEE_RECIPIENT, L1_FEE_RECIPIENT, OPERATOR_FEE_RECIPIENT},
    evm::{OpEvm, OpEvmTypes, OpTxResult, OpTxResultExt},
    transaction::{DEPOSIT_TRANSACTION_TYPE, OpTransactionError, OpTxEnvelope},
};
use alloy_consensus::{Transaction, TxEip1559, TxEip2930, TxLegacy};
use alloy_primitives::{Address, U256};
use evm2::{
    EvmFeatures, SpecId, TxResultExt,
    env::TxEnvExt,
    ethereum::{self, LazyTxEip7702, eip1559, eip2930, eip7702, legacy},
    handler::{GasSettlement, TxHandlerHooks},
    interpreter::{GasTracker, InstrStop},
    registry::{HandlerError, HandlerResult, TxRegistry, TxRequest, handler},
};
use op_alloy_consensus::TxDeposit;

/// Returns the OP transaction registry for `spec`: evm2's Ethereum handlers for the types `spec`'s
/// Ethereum rules enable (OP has no blob transactions), run with [`OpTxHandlerHooks`], and the
/// deposit handler.
pub fn op_tx_registry(spec: OpSpecId) -> TxRegistry<OpEvmTypes, OpTxResult> {
    macro_rules! op_handler {
        ($module:ident, $tx:ty) => {
            handler(
                |req: &mut TxRequest<'_, '_, OpEvmTypes, $tx>| {
                    begin_transaction(req.host, req.envelope)?;
                    $module::prepare_with_hooks::<OpEvmTypes, OpTxHandlerHooks>(req)
                },
                $module::execute_prepared::<OpEvmTypes, OpTxHandlerHooks>,
            )
        };
    }

    let eth = spec.into_eth_spec();
    let mut registry =
        TxRegistry::new().with_handler(0, OpTxEnvelope::as_legacy, op_handler!(legacy, TxLegacy));
    if eth.enables(SpecId::BERLIN) {
        registry.register(1, OpTxEnvelope::as_eip2930, op_handler!(eip2930, TxEip2930));
    }
    if eth.enables(SpecId::LONDON) {
        registry.register(2, OpTxEnvelope::as_eip1559, op_handler!(eip1559, TxEip1559));
    }
    if eth.enables(SpecId::PRAGUE) {
        registry.register(4, OpTxEnvelope::as_eip7702, op_handler!(eip7702, LazyTxEip7702));
    }
    registry.register(
        DEPOSIT_TRANSACTION_TYPE,
        OpTxEnvelope::as_deposit,
        handler(|_: &mut TxRequest<'_, '_, OpEvmTypes, TxDeposit>| Ok(()), execute_deposit),
    );
    registry
}

/// The start of every non-deposit transaction: it must carry its encoding (upstream's
/// `validate_env`), and the L1 block info is (re)loaded for the block (upstream's
/// `validate_against_state_and_deduct_caller`).
fn begin_transaction(host: &mut OpEvm<'_>, envelope: &OpTxEnvelope) -> HandlerResult<()> {
    if envelope.enveloped_tx().is_none() {
        return Err(OpTransactionError::MissingEnvelopedTx.into());
    }
    load_l1_block_info(host)?;
    host.ext_mut().l1_block_info.clear_tx_l1_cost();
    Ok(())
}

/// Loads the L1 block info from the L1 block predeploy unless it is already loaded for this
/// block. The reads are untracked: like upstream's reads from revm's database, they neither warm
/// nor journal anything.
pub fn load_l1_block_info(host: &mut OpEvm<'_>) -> HandlerResult<()> {
    let number = host.block().number;
    if host.ext().l1_block_info.l2_block == Some(number) {
        return Ok(());
    }
    let spec = host.config_spec_id();
    let state = host.state_mut();
    let info = L1BlockInfo::try_fetch(
        &mut |address: Address, slot: U256| state.storage_slot_untracked(&address, &slot),
        number,
        spec,
    )?;
    host.ext_mut().l1_block_info = info;
    Ok(())
}

/// Handler hooks implementing OP's L1 data fee, operator fee and fee vault rules on top of evm2's
/// Ethereum handlers.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpTxHandlerHooks;

impl TxHandlerHooks<OpEvmTypes> for OpTxHandlerHooks {
    /// Deducts the L1 data fee and the operator fee for the gas limit, then the upfront gas.
    ///
    /// Upstream deducts the additional cost first and requires the rest of the balance to cover
    /// the maximum gas cost and the value (`calculate_caller_fee`); evm2's sender validation has
    /// already checked the full balance against those, so the check is repeated here on what is
    /// left after the additional cost.
    fn before_execution(
        host: &mut OpEvm<'_>,
        envelope: &OpTxEnvelope,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        if !host.feature(EvmFeatures::FEE_CHARGE) {
            return ethereum::charge_upfront(host, caller, upfront_fee);
        }
        let spec = host.config_spec_id();
        let Some(additional_cost) = host.ext_mut().l1_block_info.tx_cost_with_tx(envelope, spec)
        else {
            return Err(OpTransactionError::MissingEnvelopedTx.into());
        };
        let balance_check = host.feature(EvmFeatures::BALANCE_CHECK);
        let max_spending = U256::from(envelope.gas_limit())
            .saturating_mul(U256::from(envelope.max_fee_per_gas()))
            .saturating_add(envelope.value());
        let mut account = host.state_mut().account(&caller)?;
        let balance = account.balance();
        let Some(balance) = balance.checked_sub(additional_cost) else {
            return Err(
                OpTransactionError::LackOfFundForMaxFee { fee: additional_cost, balance }.into()
            );
        };
        if balance_check && balance < max_spending {
            return Err(
                OpTransactionError::LackOfFundForMaxFee { fee: max_spending, balance }.into()
            );
        }
        account.set_balance(balance.saturating_sub(upfront_fee));
        Ok(())
    }

    /// Settles the transaction with evm2's Ethereum rules, then refunds the operator fee of the
    /// unused gas and pays the vaults.
    fn settle_transaction(
        host: &mut OpEvm<'_>,
        envelope: &OpTxEnvelope,
        gas: GasSettlement<OpEvmTypes>,
    ) -> HandlerResult<OpTxResult> {
        let caller = gas.caller;
        let gas_limit = gas.gas_limit;
        let result = ethereum::default_settle_gas(host, gas)?;
        if !host.feature(EvmFeatures::FEE_CHARGE) {
            return Ok(result);
        }
        let spec = host.config_spec_id();
        let basefee = host.block().basefee;
        let Some(enveloped_tx) = envelope.enveloped_tx() else {
            return Err(OpTransactionError::MissingEnvelopedTx.into());
        };
        let gas_used = result.tx_gas_used();
        let l1_block_info = &mut host.ext_mut().l1_block_info;
        let operator_fee_refund = l1_block_info.operator_fee_refund(gas_limit, gas_used, spec);
        let l1_cost = l1_block_info.calculate_tx_l1_cost(enveloped_tx, spec);
        let operator_fee_cost = if spec.is_enabled_in(OpSpecId::ISTHMUS) {
            l1_block_info.operator_fee_charge(enveloped_tx, U256::from(gas_used), spec)
        } else {
            U256::ZERO
        };
        l1_block_info.clear_tx_l1_cost();
        let base_fee_amount = basefee.saturating_mul(U256::from(gas_used));

        host.state_mut().account(&caller)?.add_balance(operator_fee_refund);
        // Send fees to their respective recipients
        for (recipient, amount) in [
            (L1_FEE_RECIPIENT, l1_cost),
            (BASE_FEE_RECIPIENT, base_fee_amount),
            (OPERATOR_FEE_RECIPIENT, operator_fee_cost),
        ] {
            host.state_mut().account(&recipient)?.add_balance(amount);
        }
        Ok(result)
    }
}

/// Executes a deposit transaction.
///
/// A deposit is never rejected. From Regolith, one that halts or is invalid is a failed deposit
/// ([`failed_deposit`]); before Regolith a halted deposit is included as a halt, and an invalid
/// one is a failed deposit too. Database and fatal errors are surfaced.
pub fn execute_deposit(
    req: TxRequest<'_, '_, OpEvmTypes, TxDeposit>,
    (): (),
) -> HandlerResult<OpTxResult> {
    let host = req.host;
    let tx = req.tx.inner();
    let spec = host.config_spec_id();
    match run_deposit(host, tx, spec) {
        Ok(result) if !(result.stop.is_halt() && spec.is_enabled_in(OpSpecId::REGOLITH)) => {
            Ok(result)
        }
        Err(error @ (HandlerError::Database(_) | HandlerError::Fatal(_))) => Err(error),
        Ok(_) | Err(_) => failed_deposit(host, tx, spec),
    }
}

/// Runs a deposit (upstream's `Handler::run` with its deposit arms).
fn run_deposit(host: &mut OpEvm<'_>, tx: &TxDeposit, spec: OpSpecId) -> HandlerResult<OpTxResult> {
    let regolith = spec.is_enabled_in(OpSpecId::REGOLITH);
    // validate_env: no Ethereum checks; a system transaction is not allowed from Regolith on.
    if tx.is_system_transaction && regolith {
        return Err(OpTransactionError::DepositSystemTxPostRegolith.into());
    }

    // validate_initial_tx_gas still applies to deposits.
    let caller = tx.from;
    let (intrinsic, floor_gas) =
        ethereum::intrinsic_and_floor_gas(host.version(), caller, tx.to, &tx.input, 0, 0, tx.value);
    ethereum::validate_intrinsic_gas(tx.gas_limit, intrinsic, 0)?;
    ethereum::validate_floor_gas(tx.gas_limit, floor_gas)?;
    ethereum::validate_execution_gas_limit_cap(host.version(), tx.gas_limit, intrinsic, floor_gas)?;

    // validate_against_state_and_deduct_caller, deposit arm: the mint is credited, no gas is
    // bought (a deposit's gas price is zero), and the nonce is bumped.
    let balance_check = host.feature(EvmFeatures::BALANCE_CHECK);
    let sender_nonce = {
        let mut sender = host.state_mut().account(&caller)?;
        let mut balance = sender.balance().saturating_add(tx.mint);
        if !balance_check {
            // Not consensus critical: the balance covers at least the value (testing).
            balance = balance.max(tx.value);
        }
        sender.set_balance(balance);
        // The sender is warm from the start of the transaction (EIP-2929).
        sender.warm();
        let nonce = sender.nonce();
        // Upstream bumps a call's nonce here and a create's in its frame; evm2's frame takes the
        // nonce the create address is derived from, as for Ethereum transactions.
        sender.bump_nonce();
        nonce
    };
    ethereum::warm_base_accounts(host, tx.to);

    // tx_gas: a deposit is exempt from EIP-7825's transaction gas limit cap; with no OP fork
    // enabling EIP-8037, all of its gas is execution gas.
    let execution_gas_limit = tx.gas_limit - intrinsic;
    *host.tx_env_mut() = TxEnvExt {
        origin: caller,
        gas_price: U256::ZERO,
        chain_id: U256::from(host.version().chain_id),
        ..TxEnvExt::default()
    };
    let mut tx_gas = GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, 0);
    let frame = ethereum::prepare_initial_frame(
        host,
        caller,
        sender_nonce,
        tx.to,
        &tx.input,
        tx.value,
        &mut tx_gas,
    )?;
    let mut result =
        ethereum::execute_initial_frame(host, frame, &mut tx_gas, execution_gas_limit, 0)?;

    // last_frame_result and refund, deposit rules: before Regolith a deposit uses its whole gas
    // limit and gets no refund, and a successful system transaction uses none.
    if !regolith {
        result.gas.spend_all();
        result.gas.set_refunded(0);
        if tx.is_system_transaction && result.stop.is_success() {
            result.gas.erase_cost(execution_gas_limit);
        }
    }

    // No reimbursement (the gas price is zero) and no beneficiary reward for a deposit.
    let mut result = ethereum::finalize_gas(
        host,
        GasSettlement {
            caller,
            gas_price: U256::ZERO,
            gas_limit: tx.gas_limit,
            floor_gas,
            initial_state_gas: 0,
            state_refund: 0,
            result,
        },
    )?;
    if !regolith && tx.is_system_transaction && result.stop.is_success() {
        // The intrinsic gas is part of the cost a Bedrock system transaction does not incur.
        result.total_gas_spent = 0;
        result.refunded = 0;
    }
    Ok(result)
}

/// Handles a failed deposit (upstream's `catch_error_failed_deposit`): all of its changes are
/// discarded, then its sender's nonce is bumped and the mint credited, and it uses its gas limit
/// (before Regolith, a system transaction uses none). See the deposits spec:
/// <https://specs.optimism.io/protocol/deposits.html#execution>.
fn failed_deposit(
    host: &mut OpEvm<'_>,
    tx: &TxDeposit,
    spec: OpSpecId,
) -> HandlerResult<OpTxResult> {
    host.state_mut().clear_transaction_state();
    {
        let mut sender = host.state_mut().account(&tx.from)?;
        sender.bump_nonce();
        // saturating at `U256::MAX`, as the mint does when the deposit succeeds
        let balance = sender.balance().saturating_add(tx.mint);
        sender.set_balance(balance);
    }
    let gas_used = if spec.is_enabled_in(OpSpecId::REGOLITH) || !tx.is_system_transaction {
        tx.gas_limit
    } else {
        0
    };
    Ok(TxResultExt {
        status: false,
        total_gas_spent: gas_used,
        // evm2 has no failed-deposit stop; `ext.failed_deposit` says what happened.
        stop: InstrStop::OutOfGas,
        ext: OpTxResultExt { failed_deposit: true, cip64_base_fee: None },
        ..TxResultExt::default()
    })
}
