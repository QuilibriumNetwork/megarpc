//! Celo's transaction handlers (celo-revm's `handler.rs`, celo-kona `main`, MIT), on evm2 beside
//! OP's (op-revm's port).
//!
//! Every transaction first loads the block's fee-currency context ([`system`]). Then:
//!
//! - **Native-fee transactions** (legacy, EIP-2930/1559/7702, and CIP-64 without a fee currency)
//!   run OP's rules ([`CeloTxHandlerHooks`]) with one change: the base fee goes to the FeeHandler,
//!   not OP's base fee vault. Two historical transactions with a wrong chain id are accepted
//!   (op-geth's EIP-2930 sender recovery bug).
//! - **CIP-64 transactions paying in a fee currency** ([`execute_cip64`]): the base fee is
//!   converted at the block's rate; the transaction's fees are checked in the currency (the max
//!   fee against `balanceOf`, from the CIP-64 max-fee rule, with one historical exception); its
//!   intrinsic gas gains the currency's; the effective fee for the gas limit is debited through
//!   `debitGasFees` before the nonce and native balance checks (which see the debited state), the
//!   whole rolled back if those reject it; after execution `creditGasFees` returns the refund and
//!   pays the tip (to the coinbase, or the FeeHandler for a zero coinbase) and the base fee (to the
//!   FeeHandler). The debit's and credit's logs stay in the receipt around the transaction's, also
//!   when it reverts. Before Karst a negative refund counter (a slot the debit cleared, refilled)
//!   wraps to the maximum refund, as revm's does; from Karst it is zero.
//! - **Deposits** run OP's handler.

use alloy_consensus::{TxEip1559, TxEip2930, TxLegacy};
use alloy_eips::Typed2718;
use alloy_primitives::{Address, B256, U256, b256, keccak256};
use celo_alloy_consensus::TxCip64;
use evm2::{
    EvmFeatures, SpecId,
    env::TxEnvExt,
    ethereum::{self, LazyTxEip7702, eip1559, eip2930, eip7702, legacy},
    handler::{GasSettlement, TxHandlerHooks},
    interpreter::GasTracker,
    registry::{HandlerError, HandlerResult, TxRegistry, TxRequest, handler},
};
use op_alloy::consensus::TxDeposit;
use op_revm::{
    OpEvm, OpEvmTypes, OpSpecId, OpTxEnvelope, OpTxHandlerHooks, OpTxResult,
    constants::{L1_FEE_RECIPIENT, OPERATOR_FEE_RECIPIENT},
    handler::{execute_deposit, load_l1_block_info},
    transaction::{CIP64_TRANSACTION_TYPE, DEPOSIT_TRANSACTION_TYPE, OpTransactionError},
};

use crate::evm::{addresses, celo_state, system};

/// A Celo transaction's rejection (celo-revm's `InvalidTransaction` strings).
#[derive(Debug, thiserror::Error)]
pub enum CeloTransactionError {
    #[error(transparent)]
    NotRegistered(#[from] system::NotRegistered),
    #[error("base fee in ERC20 overflows u128")]
    BaseFeeOverflow,
    #[error("Failed to debit gas fees: {0}")]
    Debit(String),
    #[error("Failed to credit gas fees: {0}")]
    Credit(String),
    #[error("lack of funds ({balance}) for max fee ({fee})")]
    LackOfFundForMaxFee { fee: U256, balance: U256 },
    #[error("overflow payment in transaction")]
    OverflowPayment,
}

impl From<CeloTransactionError> for HandlerError {
    fn from(error: CeloTransactionError) -> Self {
        Self::External(evm2::AnyError::new(error))
    }
}

/// Transactions with wrong chain ids accepted historically (op-geth's EIP-2930 sender recovery
/// bug, celo-org/op-geth#454): `(tx hash, network, block)`.
const LEGACY_CHAIN_ID_EXCEPTIONS: [(B256, u64, u64); 2] = [
    (b256!("4564b9903cfe18814ffc2696e1ad141d9cc3a549dc4f5726e15f7be2e0ccaa25"), 11142220, 12531083),
    (b256!("d6bdf3261df7e7a4db6bbc486bf091eb62dfd2883e335c31219b6a37d3febca1"), 42220, 53619115),
];

/// CIP-64 transactions included although the sender couldn't afford `gas_limit * max_fee` in the
/// currency (celo-kona#292; op-geth's list).
const CIP64_MAX_FEE_EXCEPTIONS: [(B256, u64, u64); 1] =
    [(b256!("e9e0248cf5b02ce016b195690fbb168f08eeeff7b9b353a52ecf98f4229ba834"), 42220, 75046581)];

fn is_exception(exceptions: &[(B256, u64, u64)], host: &OpEvm<'_>, envelope: &OpTxEnvelope) -> bool {
    let chain_id = host.version().chain_id;
    let number: u64 = host.block().number.saturating_to();
    let mut matching = exceptions.iter().filter(|(_, net, block)| *net == chain_id && *block == number).peekable();
    if matching.peek().is_none() {
        return false;
    }
    let Some(encoded) = envelope.enveloped_tx() else { return false };
    let hash = keccak256(encoded);
    matching.any(|(expected, _, _)| *expected == hash)
}

/// The start of every non-deposit transaction (op-revm's `begin_transaction`), after the
/// fee-currency context.
fn begin_transaction(host: &mut OpEvm<'_>, envelope: &OpTxEnvelope) -> HandlerResult<()> {
    system::load_fee_currency_context(host)?;
    if envelope.enveloped_tx().is_none() {
        return Err(OpTransactionError::MissingEnvelopedTx.into());
    }
    load_l1_block_info(host)?;
    host.ext_mut().l1_block_info.clear_tx_l1_cost();
    Ok(())
}

/// Celo's transaction registry for `spec`: OP's types with Celo's hooks, CIP-64 and deposits.
pub fn celo_tx_registry(spec: OpSpecId) -> TxRegistry<OpEvmTypes, OpTxResult> {
    macro_rules! celo_handler {
        ($module:ident, $tx:ty) => {
            handler(
                |req: &mut TxRequest<'_, '_, OpEvmTypes, $tx>| {
                    begin_transaction(req.host, req.envelope)?;
                    $module::prepare_with_hooks::<OpEvmTypes, CeloTxHandlerHooks>(req)
                },
                $module::execute_prepared::<OpEvmTypes, CeloTxHandlerHooks>,
            )
        };
    }

    let eth = spec.into_eth_spec();
    let mut registry = TxRegistry::new().with_handler(
        0,
        OpTxEnvelope::as_legacy,
        handler(
            |req: &mut TxRequest<'_, '_, OpEvmTypes, TxLegacy>| {
                begin_transaction(req.host, req.envelope)?;
                if is_exception(&LEGACY_CHAIN_ID_EXCEPTIONS, req.host, req.envelope) {
                    let mut fixed = TxLegacy::clone(req.tx.inner());
                    fixed.chain_id = Some(req.host.version().chain_id);
                    let mut fixed_req = TxRequest {
                        envelope: req.envelope,
                        tx: alloy_consensus::transaction::Recovered::new_unchecked(&fixed, req.tx.signer()),
                        host: &mut *req.host,
                        _non_exhaustive: (),
                    };
                    return legacy::prepare_with_hooks::<OpEvmTypes, CeloTxHandlerHooks>(&mut fixed_req);
                }
                legacy::prepare_with_hooks::<OpEvmTypes, CeloTxHandlerHooks>(req)
            },
            legacy::execute_prepared::<OpEvmTypes, CeloTxHandlerHooks>,
        ),
    );
    if eth.enables(SpecId::BERLIN) {
        registry.register(
            1,
            OpTxEnvelope::as_eip2930,
            handler(
                |req: &mut TxRequest<'_, '_, OpEvmTypes, TxEip2930>| {
                    begin_transaction(req.host, req.envelope)?;
                    if is_exception(&LEGACY_CHAIN_ID_EXCEPTIONS, req.host, req.envelope) {
                        let mut fixed = TxEip2930::clone(req.tx.inner());
                        fixed.chain_id = req.host.version().chain_id;
                        let mut fixed_req = TxRequest {
                            envelope: req.envelope,
                            tx: alloy_consensus::transaction::Recovered::new_unchecked(&fixed, req.tx.signer()),
                            host: &mut *req.host,
                            _non_exhaustive: (),
                        };
                        return eip2930::prepare_with_hooks::<OpEvmTypes, CeloTxHandlerHooks>(&mut fixed_req);
                    }
                    eip2930::prepare_with_hooks::<OpEvmTypes, CeloTxHandlerHooks>(req)
                },
                eip2930::execute_prepared::<OpEvmTypes, CeloTxHandlerHooks>,
            ),
        );
    }
    if eth.enables(SpecId::LONDON) {
        registry.register(2, OpTxEnvelope::as_eip1559, celo_handler!(eip1559, TxEip1559));
        registry.register(
            CIP64_TRANSACTION_TYPE,
            OpTxEnvelope::as_cip64,
            handler(prepare_cip64, execute_cip64),
        );
    }
    if eth.enables(SpecId::PRAGUE) {
        registry.register(4, OpTxEnvelope::as_eip7702, celo_handler!(eip7702, LazyTxEip7702));
    }
    registry.register(
        DEPOSIT_TRANSACTION_TYPE,
        OpTxEnvelope::as_deposit,
        handler(
            |req: &mut TxRequest<'_, '_, OpEvmTypes, TxDeposit>| {
                system::load_fee_currency_context(req.host)?;
                Ok(())
            },
            execute_deposit,
        ),
    );
    registry
}

/// OP's hooks with the base fee paid to the FeeHandler.
#[derive(Clone, Copy, Debug, Default)]
pub struct CeloTxHandlerHooks;

impl TxHandlerHooks<OpEvmTypes> for CeloTxHandlerHooks {
    fn before_execution(
        host: &mut OpEvm<'_>,
        envelope: &OpTxEnvelope,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        <OpTxHandlerHooks as TxHandlerHooks<OpEvmTypes>>::before_execution(host, envelope, caller, upfront_fee)
    }

    /// op-revm's settlement (its `OpTxHandlerHooks::settle_transaction`), the base fee to the
    /// FeeHandler (celo-revm's `reward_beneficiary`).
    fn settle_transaction(
        host: &mut OpEvm<'_>,
        envelope: &OpTxEnvelope,
        gas: GasSettlement<OpEvmTypes>,
    ) -> HandlerResult<OpTxResult> {
        let caller = gas.caller;
        let gas_limit = gas.gas_limit;
        let mut result = ethereum::default_settle_gas(host, gas)?;
        if envelope.ty() == CIP64_TRANSACTION_TYPE {
            // (a native-fee CIP-64 receipt carries the native base fee)
            result.ext.cip64_base_fee = Some(host.block().basefee.saturating_to());
        }
        if !host.feature(EvmFeatures::FEE_CHARGE) {
            return Ok(result);
        }
        let spec = host.config_spec_id();
        let basefee = host.block().basefee;
        let Some(enveloped_tx) = envelope.enveloped_tx() else {
            return Err(OpTransactionError::MissingEnvelopedTx.into());
        };
        let gas_used = result.tx_gas_used();
        let fee_handler = addresses(host).fee_handler;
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
        for (recipient, amount) in
            [(L1_FEE_RECIPIENT, l1_cost), (fee_handler, base_fee_amount), (OPERATOR_FEE_RECIPIENT, operator_fee_cost)]
        {
            host.state_mut().account(&recipient)?.add_balance(amount);
        }
        Ok(result)
    }
}

/// What a CIP-64 transaction's preparation leaves for its execution.
pub struct PreparedCip64 {
    caller: Address,
    gas_price: U256,
    intrinsic: u64,
    floor_gas: u64,
    sender_nonce: u64,
    /// Set for a transaction paying in a fee currency.
    erc20: Option<Erc20Fee>,
}

struct Erc20Fee {
    currency: Address,
    base_fee_in_erc20: u128,
    effective_gas_price: u128,
    debit_gas_spent: u64,
    max_allowed_gas_cost: u64,
}

fn base_fee_in(host: &OpEvm<'_>, currency: Option<Address>) -> HandlerResult<u128> {
    let state = celo_state(host).ok_or_else(|| HandlerError::UnsupportedTransactionType(CIP64_TRANSACTION_TYPE))?;
    let converted = state.fee_currencies.celo_to_currency(currency, host.block().basefee).map_err(CeloTransactionError::from)?;
    converted.try_into().map_err(|_| CeloTransactionError::BaseFeeOverflow.into())
}

/// EIP-1559's effective price.
const fn effective_price(max_fee: u128, priority: u128, base_fee: u128) -> u128 {
    let tip_cap = max_fee.saturating_sub(base_fee);
    base_fee.saturating_add(if priority < tip_cap { priority } else { tip_cap })
}

fn prepare_cip64(req: &mut TxRequest<'_, '_, OpEvmTypes, TxCip64>) -> HandlerResult<PreparedCip64> {
    begin_transaction(req.host, req.envelope)?;
    let caller = req.tx.signer();
    let tx = req.tx.inner();
    let host = &mut *req.host;
    let currency = tx.fee_currency;
    let base_fee_in_erc20 = base_fee_in(host, currency)?;

    // validate_env, CIP-64's arm: the chain id, and the fee caps against the base fee in the
    // currency; then OP's generic checks
    ethereum::validate_chain_id(host.version(), Some(tx.chain_id), false)?;
    ethereum::validate_priority_fee(
        host.version(),
        U256::from(tx.max_fee_per_gas),
        U256::from(tx.max_priority_fee_per_gas),
    )?;
    ethereum::validate_gas_price(host.version(), U256::from(tx.max_fee_per_gas), U256::from(base_fee_in_erc20))?;
    ethereum::validate_tx_gas_limit_cap(host.version(), tx.gas_limit)?;
    ethereum::validate_block_gas_limit(host.version(), tx.gas_limit, host.block().gas_limit)?;
    ethereum::validate_create_initcode(host.version(), tx.to, &tx.input)?;
    ethereum::validate_nonce_not_overflow(tx.nonce)?;

    // the intrinsic gas, with the currency's (not the floor's)
    let surcharge = celo_state(host)
        .map(|state| state.fee_currencies.currency_intrinsic_gas_cost(currency))
        .transpose()
        .map_err(CeloTransactionError::from)?
        .unwrap_or(0);
    let (accounts, keys) = ethereum::access_list_counts(&tx.access_list);
    let (mut intrinsic, floor_gas) =
        ethereum::intrinsic_and_floor_gas(host.version(), caller, tx.to, &tx.input, accounts, keys, tx.value);
    intrinsic = intrinsic.saturating_add(surcharge.min(u64::MAX - intrinsic));
    ethereum::validate_intrinsic_gas(tx.gas_limit, intrinsic, 0)?;
    ethereum::validate_floor_gas(tx.gas_limit, floor_gas)?;
    ethereum::validate_execution_gas_limit_cap(host.version(), tx.gas_limit, intrinsic, floor_gas)?;

    let Some(currency) = currency else {
        // CELO: as an EIP-1559 transaction, with OP's fees
        let gas_price = U256::from(effective_price(tx.max_fee_per_gas, tx.max_priority_fee_per_gas, base_fee_in_erc20));
        let max_gas_cost = U256::from(tx.gas_limit) * U256::from(tx.max_fee_per_gas);
        let sender_nonce =
            ethereum::validate_sender_and_bump_nonce(host, caller, tx.nonce, max_gas_cost.saturating_add(tx.value))?;
        ethereum::warm_base_accounts(host, tx.to);
        ethereum::warm_access_list(host, &tx.access_list);
        CeloTxHandlerHooks::before_execution(host, req.envelope, caller, U256::from(tx.gas_limit) * gas_price)?;
        return Ok(PreparedCip64 { caller, gas_price, intrinsic, floor_gas, sender_nonce, erc20: None });
    };

    // a fee currency: the debit, then the state checks against it, as one rollbackable unit
    let effective_gas_price = effective_price(tx.max_fee_per_gas, tx.max_priority_fee_per_gas, base_fee_in_erc20);
    let checkpoint = host.state().checkpoint();
    let debited = (|| -> HandlerResult<(u64, u64, u64)> {
        if !is_exception(&CIP64_MAX_FEE_EXCEPTIONS, host, req.envelope) {
            let max_gas_cost = U256::from(tx.gas_limit).saturating_mul(U256::from(tx.max_fee_per_gas));
            let balance = system::balance_of(host, currency, caller).map_err(|e| match e {
                system::CallError::Fatal(e) => e,
                system::CallError::Failed(e) => CeloTransactionError::Debit(format!("max-fee balanceOf read: {e}")).into(),
            })?;
            if balance < max_gas_cost {
                return Err(CeloTransactionError::LackOfFundForMaxFee { fee: max_gas_cost, balance }.into());
            }
        }
        let gas_cost = (tx.gas_limit as u128)
            .checked_mul(effective_gas_price)
            .map(U256::from)
            .ok_or(CeloTransactionError::OverflowPayment)?;
        let max_allowed = celo_state(host)
            .map(|state| state.fee_currencies.max_allowed_currency_intrinsic_gas_cost(currency))
            .transpose()
            .map_err(CeloTransactionError::from)?
            .unwrap_or(0);
        let debit_gas_spent =
            system::debit_gas_fees(host, currency, caller, gas_cost, max_allowed).map_err(|e| match e {
                system::CallError::Fatal(e) => e,
                system::CallError::Failed(e) => CeloTransactionError::Debit(format!("core contract execution failed: {e}")).into(),
            })?;
        // nonce and code, and the value against the native balance (fees are in the currency)
        let sender_nonce = ethereum::validate_sender_and_bump_nonce(host, caller, tx.nonce, tx.value)?;
        Ok((debit_gas_spent, max_allowed, sender_nonce))
    })();
    let (debit_gas_spent, max_allowed_gas_cost, sender_nonce) = match debited {
        Ok(debited) => {
            // (as a committed system call: its transient storage goes)
            host.state_mut().clear_transient_storage();
            debited
        }
        Err(error) => {
            let features = host.version().features;
            host.state_mut().rollback(checkpoint, features);
            return Err(error);
        }
    };
    ethereum::warm_base_accounts(host, tx.to);
    ethereum::warm_access_list(host, &tx.access_list);
    Ok(PreparedCip64 {
        caller,
        gas_price: U256::from(effective_gas_price),
        intrinsic,
        floor_gas,
        sender_nonce,
        erc20: Some(Erc20Fee { currency, base_fee_in_erc20, effective_gas_price, debit_gas_spent, max_allowed_gas_cost }),
    })
}

fn execute_cip64(req: TxRequest<'_, '_, OpEvmTypes, TxCip64>, prepared: PreparedCip64) -> HandlerResult<OpTxResult> {
    let PreparedCip64 { caller, gas_price, intrinsic, floor_gas, sender_nonce, erc20 } = prepared;
    let tx = req.tx.inner();
    let host = req.host;
    let (execution_gas_limit, reservoir) = ethereum::initial_gas_and_reservoir(host.version(), tx.gas_limit, intrinsic, 0);
    *host.tx_env_mut() = TxEnvExt {
        origin: caller,
        gas_price,
        chain_id: U256::from(host.version().chain_id),
        ..TxEnvExt::default()
    };
    let mut tx_gas = GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir);
    let frame = ethereum::prepare_initial_frame(host, caller, sender_nonce, tx.to, &tx.input, tx.value, &mut tx_gas)?;
    let mut result = ethereum::execute_initial_frame(host, frame, &mut tx_gas, execution_gas_limit, reservoir)?;
    // revm reads a negative refund counter as a huge `u64`, which the cap turns into the maximum
    // refund; Karst zeroes it
    if result.gas.refunded() < 0 {
        result.gas.set_refunded(if host.config_spec_id().is_enabled_in(OpSpecId::KARST) { 0 } else { i64::MAX });
    }
    let settlement =
        GasSettlement { caller, gas_price, gas_limit: tx.gas_limit, floor_gas, initial_state_gas: 0, state_refund: 0, result };
    let Some(fee) = erc20 else {
        return CeloTxHandlerHooks::settle_transaction(host, req.envelope, settlement);
    };
    // the fee currency: no native refund or rewards; the credit does all of it
    let mut result = ethereum::finalize_gas(host, settlement)?;
    result.ext.cip64_base_fee = Some(fee.base_fee_in_erc20);
    if !host.feature(EvmFeatures::FEE_CHARGE) {
        return Ok(result);
    }
    let addresses = addresses(host);
    let mut fee_recipient = host.block().beneficiary;
    if fee_recipient == Address::ZERO {
        // (not every currency takes a zero receiver)
        fee_recipient = addresses.fee_handler;
    }
    let gas_used = result.tx_gas_used();
    let tip_price = fee.effective_gas_price - fee.base_fee_in_erc20;
    let tip = U256::from(tip_price.saturating_mul(gas_used as u128));
    let refund = U256::from(fee.effective_gas_price.saturating_mul(tx.gas_limit.saturating_sub(gas_used) as u128));
    let base = U256::from(fee.base_fee_in_erc20.saturating_mul(gas_used as u128));
    let gas_limit = fee.max_allowed_gas_cost.saturating_sub(fee.debit_gas_spent);
    system::credit_gas_fees(host, fee.currency, caller, fee_recipient, addresses.fee_handler, refund, tip, base, gas_limit)
        .map_err(|e| match e {
            system::CallError::Fatal(e) => e,
            system::CallError::Failed(e) => HandlerError::from(CeloTransactionError::Credit(format!("core contract execution failed: {e}"))),
        })?;
    Ok(result)
}
