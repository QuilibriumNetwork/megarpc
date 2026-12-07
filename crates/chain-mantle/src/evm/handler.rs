//! Mantle's transaction rules on evm2 (mantle-xyz/revm v107-mantle-arsia.2's
//! `op-revm/src/handler.rs`, MIT, ported): evm2's Ethereum handlers run with [`MantleHooks`], and
//! deposits have their own handler ([`execute_deposit`]).
//!
//! Before Arsia, a transaction's gas is in MNT-scaled units: the intrinsic and floor gas are
//! multiplied by the token ratio `r`, the L1 cost is turned into gas at the effective price and
//! taken out, and the frame runs with `(gas_limit - intrinsic * r - l1_gas) / r`. evm2 gives a
//! frame `gas_limit - intrinsic`, so [`MantleHooks::adjust_intrinsic_gas`] sets the intrinsic to
//! `gas_limit` less that frame gas. Settlement then redoes revm's accounting: the refund is capped
//! against `gas_limit / r` less the remaining gas, and the refund and remaining gas are scaled back
//! by `r`. Only the base fee vault and the coinbase are paid.
//!
//! From Arsia, a transaction runs as OP's at Jovian with Mantle's L1 cost (times the ratio) and
//! the operator fee: both deducted before execution, the unused gas's operator fee refunded, and
//! the L1 fee, base fee and operator fee paid to their vaults.
//!
//! Before Everest an EIP-1559 transaction may be a meta transaction ([`super::meta_tx`]; Mantle's
//! op-geth v1.6.4 `state_transition.go`, LGPL, ported): its payload runs, its intrinsic gas is the
//! payload's (from V3 the whole data's), and its sponsor pays its percent of the gas bought and
//! gets that percent of the refund.

use alloy_consensus::{Transaction, TxEip1559};
use alloy_primitives::{Address, Bytes, Log, LogData, U256};
use evm2::{
    EvmFeatures, SpecId, TxResultExt,
    env::TxEnvExt,
    ethereum::{self, LazyTxEip7702, eip1559, eip2930, eip7702, legacy},
    handler::{GasSettlement, TxHandlerHooks},
    interpreter::{GasTracker, InstrStop},
    registry::{HandlerError, HandlerResult, TxRegistry, TxRequest, handler},
};
use op_revm::constants::{BASE_FEE_RECIPIENT, L1_FEE_RECIPIENT, OPERATOR_FEE_RECIPIENT};
use op_revm::{MantleDeposit, OpEvm, OpEvmTypes, OpTransactionError, OpTxEnvelope, OpTxResult};

use super::l1::{GAS_ORACLE_CONTRACT, MantleL1Info};
use super::meta_tx::{self, MetaSettlement, MetaTxError};
use super::{MantleState, mantle_state, mantle_state_mut};

/// Why a Mantle transaction is invalid.
#[derive(Debug, thiserror::Error)]
pub enum MantleTransactionError {
    #[error("the token ratio overflows the transaction's gas")]
    GasOverflow,
    #[error("the transaction's L1 cost ({l1_gas} gas) exceeds its gas after the intrinsic gas ({gas})")]
    CallGasCostMoreThanGasLimit { l1_gas: u64, gas: u64 },
    #[error("the transaction's L1 cost doesn't fit in 64 bits of gas")]
    TxL1CostOutOfRange,
    #[error("no Mantle state on the EVM")]
    NotMantle,
    #[error("a deposit's creation code exceeds EIP-3860's limit")]
    CreateInitCodeSizeLimit,
    #[error(transparent)]
    BvmEth(#[from] super::bvm_eth::BvmEthError),
    #[error(transparent)]
    MetaTx(#[from] MetaTxError),
}

impl From<MantleTransactionError> for HandlerError {
    fn from(e: MantleTransactionError) -> Self {
        match e {
            MantleTransactionError::NotMantle => HandlerError::Fatal(evm2::AnyError::new(e)),
            e => HandlerError::External(evm2::AnyError::new(e)),
        }
    }
}

/// An invalid transaction (a rejection, not a fatal error).
fn invalid(e: MantleTransactionError) -> HandlerError {
    HandlerError::External(evm2::AnyError::new(e))
}

fn state<'e>(host: &'e OpEvm<'_>) -> HandlerResult<&'e MantleState> {
    mantle_state(host).ok_or_else(|| MantleTransactionError::NotMantle.into())
}

fn state_mut<'e>(host: &'e mut OpEvm<'_>) -> HandlerResult<&'e mut MantleState> {
    mantle_state_mut(host).ok_or_else(|| MantleTransactionError::NotMantle.into())
}

/// Mantle's transaction registry for `spec`'s Ethereum rules.
pub fn mantle_tx_registry(eth: SpecId) -> TxRegistry<OpEvmTypes, OpTxResult> {
    macro_rules! mantle_handler {
        ($module:ident, $tx:ty) => {
            handler(
                |req: &mut TxRequest<'_, '_, OpEvmTypes, $tx>| {
                    begin_transaction(req.host, req.envelope)?;
                    $module::prepare_with_hooks::<OpEvmTypes, MantleHooks>(req)
                },
                $module::execute_prepared::<OpEvmTypes, MantleHooks>,
            )
        };
    }
    let mut registry = TxRegistry::new().with_handler(0, OpTxEnvelope::as_legacy, mantle_handler!(legacy, alloy_consensus::TxLegacy));
    if eth.enables(SpecId::BERLIN) {
        registry.register(1, OpTxEnvelope::as_eip2930, mantle_handler!(eip2930, alloy_consensus::TxEip2930));
    }
    if eth.enables(SpecId::LONDON) {
        registry.register(2, OpTxEnvelope::as_eip1559, handler(prepare_eip1559, execute_eip1559));
    }
    if eth.enables(SpecId::PRAGUE) {
        registry.register(4, OpTxEnvelope::as_eip7702, mantle_handler!(eip7702, LazyTxEip7702));
    }
    registry.register(
        op_revm::DEPOSIT_TRANSACTION_TYPE,
        OpTxEnvelope::as_mantle_deposit,
        handler(|_: &mut TxRequest<'_, '_, OpEvmTypes, MantleDeposit>| Ok(()), execute_deposit),
    );
    registry
}

/// The start of every non-deposit transaction: its encoding is required, the L1 info reloads when
/// stale, and a transaction to the GasPriceOracle marks it stale for the next.
fn begin_transaction(host: &mut OpEvm<'_>, envelope: &OpTxEnvelope) -> HandlerResult<()> {
    if envelope.enveloped_tx().is_none() {
        return Err(OpTransactionError::MissingEnvelopedTx.into());
    }
    let number = host.block().number;
    let arsia = state(host)?.spec.is_arsia();
    if state(host)?.l1.l2_block() != Some(number) {
        let db = host.state_mut();
        let info = MantleL1Info::fetch(
            &mut |address: Address, slot: U256| db.storage_slot_untracked(&address, &slot),
            number,
            arsia,
        )?;
        state_mut(host)?.l1 = info;
    }
    let l1 = &mut state_mut(host)?.l1;
    l1.clear_tx_l1_cost();
    if envelope.to() == Some(GAS_ORACLE_CONTRACT) {
        l1.reset_l2_block();
    }
    apply_proxy_owner_upgrade(host)
}

/// The L2ProxyAdmin predeploy, its owner slot, and the owner op-geth writes there from the
/// upgrade's time (`IsProxyOwnerUpgrade`: before every transaction, inside a failed deposit's
/// reverted state; only the first write changes anything).
const L2_PROXY_ADMIN: Address = alloy_primitives::address!("0x4200000000000000000000000000000000000018");
const NEW_PROXY_ADMIN_OWNER: Address = alloy_primitives::address!("0x09734bB3980906Bb217305EA6Bd34256feEAB105");

fn apply_proxy_owner_upgrade(host: &mut OpEvm<'_>) -> HandlerResult<()> {
    if state(host)?.proxy_owner_upgrade {
        let owner = U256::from_be_slice(NEW_PROXY_ADMIN_OWNER.into_word().as_slice());
        host.state_mut().storage_slot(&L2_PROXY_ADMIN, U256::ZERO)?.set(owner);
    }
    Ok(())
}

/// The effective gas price of `envelope` at `basefee`.
fn effective_price(envelope: &OpTxEnvelope, basefee: U256) -> u128 {
    envelope.effective_gas_price(Some(basefee.saturating_to()))
}

/// A prepared EIP-1559 transaction: an ordinary one (evm2's), or a meta transaction.
pub enum PreparedEip1559 {
    Plain(ethereum::PreparedTx),
    Meta(PreparedMeta),
}

/// A meta transaction, validated and with its gas bought.
pub struct PreparedMeta {
    caller: Address,
    gas_price: U256,
    intrinsic: u64,
    initial_state_gas: u64,
    floor_gas: u64,
    sender_nonce: u64,
    payload: Bytes,
    settlement: MetaSettlement,
}

fn meta_invalid(e: MetaTxError) -> HandlerError {
    invalid(MantleTransactionError::MetaTx(e))
}

fn prepare_eip1559(req: &mut TxRequest<'_, '_, OpEvmTypes, TxEip1559>) -> HandlerResult<PreparedEip1559> {
    begin_transaction(req.host, req.envelope)?;
    if meta_tx::has_prefix(&req.tx.inner().input) {
        prepare_meta(req).map(PreparedEip1559::Meta)
    } else {
        eip1559::prepare_with_hooks::<OpEvmTypes, MantleHooks>(req).map(PreparedEip1559::Plain)
    }
}

fn execute_eip1559(req: TxRequest<'_, '_, OpEvmTypes, TxEip1559>, prepared: PreparedEip1559) -> HandlerResult<OpTxResult> {
    match prepared {
        PreparedEip1559::Plain(prepared) => eip1559::execute_prepared::<OpEvmTypes, MantleHooks>(req, prepared),
        PreparedEip1559::Meta(prepared) => execute_meta(req, prepared),
    }
}

/// evm2's EIP-1559 preparation with op-geth's meta transaction rules (`TransactionToMessage`,
/// `buyGas`, `innerExecute`): the parameters decode and the sponsor's signature verifies, the
/// expiry hasn't passed, the intrinsic gas is the payload's (V3: the whole data's), and the gas is
/// checked at the fee cap and charged at the effective price, the sponsor's percent from the
/// sponsor and the rest (with the value) from the sender.
fn prepare_meta(req: &mut TxRequest<'_, '_, OpEvmTypes, TxEip1559>) -> HandlerResult<PreparedMeta> {
    let rules = state(req.host)?.meta_tx;
    if rules.disabled {
        return Err(meta_invalid(MetaTxError::Disabled));
    }
    let caller = req.tx.signer();
    let tx = req.tx.inner();
    let params = meta_tx::decode(&tx.input).map_err(meta_invalid)?.ok_or_else(|| meta_invalid(MetaTxError::Decode))?;
    meta_tx::verify(tx, caller, &params, rules.v2, rules.v3).map_err(meta_invalid)?;
    if U256::from(params.expire_height) < req.host.block().number {
        return Err(meta_invalid(MetaTxError::Expired));
    }

    let basefee = req.host.block().basefee;
    let max_fee_per_gas = U256::from(tx.max_fee_per_gas);
    let max_priority_fee_per_gas = U256::from(tx.max_priority_fee_per_gas);
    let gas_price = ethereum::effective_gas_price(max_fee_per_gas, max_priority_fee_per_gas, basefee);
    ethereum::validate_priority_fee(req.host.version(), max_fee_per_gas, max_priority_fee_per_gas)?;
    ethereum::validate_gas_price(req.host.version(), gas_price, basefee)?;
    ethereum::validate_chain_id(req.host.version(), Some(tx.chain_id), false)?;
    ethereum::validate_tx_gas_limit_cap(req.host.version(), tx.gas_limit)?;
    let block_gas_limit = req.host.block().gas_limit;
    ethereum::validate_block_gas_limit(req.host.version(), tx.gas_limit, block_gas_limit)?;
    let payload = params.payload.clone();
    ethereum::validate_create_initcode(req.host.version(), tx.to, &payload)?;
    ethereum::validate_nonce_not_overflow(tx.nonce)?;
    let (access_list_accounts, access_list_storage_keys) = ethereum::access_list_counts(&tx.access_list);
    let metered = if rules.v3 { &tx.input } else { &payload };
    let (mut intrinsic, mut floor_gas) = ethereum::intrinsic_and_floor_gas(
        req.host.version(),
        caller,
        tx.to,
        metered,
        access_list_accounts,
        access_list_storage_keys,
        tx.value,
    );
    let mut initial_state_gas = 0;
    MantleHooks::adjust_intrinsic_gas(req.host, req.envelope, &mut intrinsic, &mut initial_state_gas, &mut floor_gas)?;
    ethereum::validate_intrinsic_gas(tx.gas_limit, intrinsic, initial_state_gas)?;
    ethereum::validate_floor_gas(tx.gas_limit, floor_gas)?;
    ethereum::validate_execution_gas_limit_cap(req.host.version(), tx.gas_limit, intrinsic, floor_gas)?;

    let sponsor = params.gas_fee_sponsor;
    let percent = params.sponsor_percent;
    let max_gas_cost = U256::from(tx.gas_limit) * max_fee_per_gas;
    let (sponsor_max, self_max) = meta_tx::split(percent, max_gas_cost);
    if req.host.feature(EvmFeatures::BALANCE_CHECK) {
        let have = req.host.state_mut().account(&sponsor)?.balance();
        if have < sponsor_max {
            return Err(meta_invalid(MetaTxError::SponsorFunds { sponsor, have, want: sponsor_max }));
        }
        // (a sponsor that is the sender, before V3, needs the whole gas)
        let balance = req.host.state_mut().account(&caller)?.balance();
        if sponsor == caller && balance < max_gas_cost {
            return Err(HandlerError::InsufficientFunds { fee: max_gas_cost, balance });
        }
    }
    let sender_nonce =
        ethereum::validate_sender_and_bump_nonce(req.host, caller, tx.nonce, self_max.saturating_add(tx.value))?;
    ethereum::warm_base_accounts(req.host, tx.to);
    ethereum::warm_access_list(req.host, &tx.access_list);

    let (sponsor_paid, self_paid) = meta_tx::split(percent, U256::from(tx.gas_limit) * gas_price);
    if req.host.feature(EvmFeatures::FEE_CHARGE) {
        for (payer, amount) in [(sponsor, sponsor_paid), (caller, self_paid)] {
            let mut account = req.host.state_mut().account(&payer)?;
            let balance = account.balance().saturating_sub(amount);
            account.set_balance(balance);
        }
    }
    Ok(PreparedMeta {
        caller,
        gas_price,
        intrinsic,
        initial_state_gas,
        floor_gas,
        sender_nonce,
        payload,
        settlement: MetaSettlement { sponsor, percent, v3: rules.v3, sponsor_paid },
    })
}

/// Runs a prepared meta transaction's payload and settles it (always before Arsia: meta
/// transactions end at Everest).
fn execute_meta(req: TxRequest<'_, '_, OpEvmTypes, TxEip1559>, prepared: PreparedMeta) -> HandlerResult<OpTxResult> {
    let PreparedMeta { caller, gas_price, intrinsic, initial_state_gas, floor_gas, sender_nonce, payload, settlement } =
        prepared;
    let tx = req.tx.inner();
    let host = req.host;
    let (execution_gas_limit, reservoir) =
        ethereum::initial_gas_and_reservoir(host.version(), tx.gas_limit, intrinsic, initial_state_gas);
    *host.tx_env_mut() = TxEnvExt {
        origin: caller,
        gas_price,
        chain_id: U256::from(host.version().chain_id),
        ..TxEnvExt::default()
    };
    let mut tx_gas = GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir);
    let frame = ethereum::prepare_initial_frame(host, caller, sender_nonce, tx.to, &payload, tx.value, &mut tx_gas)?;
    let result = ethereum::execute_initial_frame(host, frame, &mut tx_gas, execution_gas_limit, reservoir)?;
    settle_before_arsia(
        host,
        GasSettlement { caller, gas_price, gas_limit: tx.gas_limit, floor_gas, initial_state_gas, state_refund: 0, result },
        Some(settlement),
    )
}

/// Mantle's handler hooks.
#[derive(Clone, Copy, Debug, Default)]
pub struct MantleHooks;

impl TxHandlerHooks<OpEvmTypes> for MantleHooks {
    fn adjust_intrinsic_gas(
        host: &mut OpEvm<'_>,
        envelope: &OpTxEnvelope,
        intrinsic: &mut u64,
        _initial_state_gas: &mut u64,
        floor_gas: &mut u64,
    ) -> HandlerResult<()> {
        if state(host)?.spec.is_arsia() {
            return Ok(());
        }
        let basefee = host.block().basefee;
        let gas_limit = envelope.gas_limit();
        let encoded = envelope.enveloped_tx().map(<[u8]>::to_vec).unwrap_or_default();
        let price = effective_price(envelope, basefee);
        let l1 = &mut state_mut(host)?.l1;
        let ratio = l1.token_ratio_u64();
        let scaled = intrinsic.checked_mul(ratio).ok_or_else(|| invalid(MantleTransactionError::GasOverflow))?;
        *floor_gas = floor_gas.checked_mul(ratio).ok_or_else(|| invalid(MantleTransactionError::GasOverflow))?;
        // (the scaled intrinsic must fit the gas limit, as op-geth checks)
        let after_intrinsic = gas_limit.checked_sub(scaled).ok_or_else(|| invalid(MantleTransactionError::GasOverflow))?;
        let mut l1_cost = l1.l1_cost(&encoded, false);
        if price > 0 {
            l1_cost = l1_cost.wrapping_div(U256::from(price));
        }
        if l1_cost > U256::from(after_intrinsic) {
            return Err(invalid(MantleTransactionError::CallGasCostMoreThanGasLimit {
                l1_gas: l1_cost.saturating_to(),
                gas: after_intrinsic,
            }));
        }
        let l1_gas: u64 = l1_cost.try_into().map_err(|_| invalid(MantleTransactionError::TxL1CostOutOfRange))?;
        let frame_gas = after_intrinsic.wrapping_sub(l1_gas).wrapping_div(ratio);
        *intrinsic = gas_limit - frame_gas;
        Ok(())
    }

    /// From Arsia, the L1 cost and the operator fee for the gas limit leave the balance first (OP's
    /// order), then the upfront gas; before Arsia, the upfront gas alone.
    fn before_execution(
        host: &mut OpEvm<'_>,
        envelope: &OpTxEnvelope,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        if !host.feature(EvmFeatures::FEE_CHARGE) || !state(host)?.spec.is_arsia() {
            return ethereum::charge_upfront(host, caller, upfront_fee);
        }
        let encoded = envelope.enveloped_tx().map(<[u8]>::to_vec).ok_or(OpTransactionError::MissingEnvelopedTx)?;
        let l1 = &mut state_mut(host)?.l1;
        let additional = l1.l1_cost(&encoded, true).saturating_add(l1.operator_fee_charge(&encoded, U256::from(envelope.gas_limit())));
        let balance_check = host.feature(EvmFeatures::BALANCE_CHECK);
        let max_spending = U256::from(envelope.gas_limit())
            .saturating_mul(U256::from(envelope.max_fee_per_gas()))
            .saturating_add(envelope.value());
        let mut account = host.state_mut().account(&caller)?;
        let balance = account.balance();
        let Some(balance) = balance.checked_sub(additional) else {
            return Err(OpTransactionError::LackOfFundForMaxFee { fee: additional, balance }.into());
        };
        if balance_check && balance < max_spending {
            return Err(OpTransactionError::LackOfFundForMaxFee { fee: max_spending, balance }.into());
        }
        account.set_balance(balance.saturating_sub(upfront_fee));
        Ok(())
    }

    fn settle_transaction(
        host: &mut OpEvm<'_>,
        envelope: &OpTxEnvelope,
        gas: GasSettlement<OpEvmTypes>,
    ) -> HandlerResult<OpTxResult> {
        if state(host)?.spec.is_arsia() {
            settle_arsia(host, envelope, gas)
        } else {
            settle_before_arsia(host, gas, None)
        }
    }
}

/// Before Arsia: revm's accounting in scaled units, the tip to the coinbase and the base fee to
/// its vault. A meta transaction's refund is split as its gas was bought, and from V3 the sponsor's
/// net payment is logged (`MetaTxSponsor`, from the legacy MNT contract, after any other log).
fn settle_before_arsia(
    host: &mut OpEvm<'_>,
    gas: GasSettlement<OpEvmTypes>,
    meta: Option<MetaSettlement>,
) -> HandlerResult<OpTxResult> {
    let GasSettlement { caller, gas_price, gas_limit, floor_gas, result, .. } = gas;
    let ratio = state(host)?.l1.token_ratio_u64();
    let success = result.stop.is_success();
    // revm's last frame: a success or a revert returns its remaining gas; a halt keeps none; only
    // a success keeps its refund counter
    let remaining = if success || result.stop.is_revert() { result.gas.remaining() } else { 0 };
    let counter = if success { result.gas.refunded() } else { 0 };
    // the cap against the scaled-down limit (a negative counter reads as a huge `u64`); before
    // Skadi op-geth capped it against the limit less the (unscaled) remaining gas
    let quotient = if host.spec_id().enables(SpecId::LONDON) { 5 } else { 2 };
    let spent = if state(host)?.spec.is_skadi() {
        (gas_limit / ratio).saturating_sub(remaining)
    } else {
        gas_limit.saturating_sub(remaining)
    };
    let refund = (counter as u64).min(spent / quotient);
    let refund = i64::try_from(refund.wrapping_mul(ratio)).unwrap_or(i64::MAX) as u64;
    let remaining = remaining.saturating_mul(ratio);
    let mut tx_result: OpTxResult = TxResultExt {
        status: success,
        total_gas_spent: gas_limit.saturating_sub(remaining),
        refunded: refund,
        floor_gas,
        stop: result.stop,
        output: result.output,
        created_address: result.created_address,
        ..TxResultExt::default()
    };
    if !host.feature(EvmFeatures::FEE_CHARGE) {
        return Ok(tx_result);
    }
    let used = tx_result.tx_gas_used();
    let basefee = host.block().basefee;
    let returned = U256::from(gas_limit.saturating_sub(used)) * gas_price;
    match meta {
        None => host.state_mut().account(&caller)?.add_balance(returned),
        Some(meta) => {
            let (sponsor_refund, self_refund) = meta_tx::split(meta.percent, returned);
            host.state_mut().account(&meta.sponsor)?.add_balance(sponsor_refund);
            host.state_mut().account(&caller)?.add_balance(self_refund);
            if meta.v3 {
                let amount = meta.sponsor_paid.saturating_sub(sponsor_refund);
                let topics = vec![meta_tx::SPONSOR_EVENT, meta.sponsor.into_word(), caller.into_word()];
                host.log(Log {
                    address: meta_tx::LEGACY_MNT,
                    data: LogData::new_unchecked(topics, Bytes::from(amount.to_be_bytes_vec())),
                });
            }
        }
    }
    let beneficiary = host.block().beneficiary;
    host.state_mut().account(&beneficiary)?.add_balance(U256::from(used) * gas_price.saturating_sub(basefee));
    host.state_mut().account(&BASE_FEE_RECIPIENT)?.add_balance(U256::from(used) * basefee);
    tx_result.ext = Default::default();
    Ok(tx_result)
}

/// From Arsia: OP's settlement with Mantle's L1 cost and the operator fee.
fn settle_arsia(host: &mut OpEvm<'_>, envelope: &OpTxEnvelope, gas: GasSettlement<OpEvmTypes>) -> HandlerResult<OpTxResult> {
    let caller = gas.caller;
    let gas_limit = gas.gas_limit;
    let result = ethereum::default_settle_gas(host, gas)?;
    if !host.feature(EvmFeatures::FEE_CHARGE) {
        return Ok(result);
    }
    let encoded = envelope.enveloped_tx().map(<[u8]>::to_vec).ok_or(OpTransactionError::MissingEnvelopedTx)?;
    let gas_used = result.tx_gas_used();
    let basefee = host.block().basefee;
    let l1 = &mut state_mut(host)?.l1;
    let operator_refund = l1.operator_fee_refund(gas_limit, gas_used);
    let l1_cost = l1.l1_cost(&encoded, true);
    let operator_fee = l1.operator_fee_charge(&encoded, U256::from(gas_used));
    l1.clear_tx_l1_cost();
    host.state_mut().account(&caller)?.add_balance(operator_refund);
    for (recipient, amount) in [
        (BASE_FEE_RECIPIENT, basefee.saturating_mul(U256::from(gas_used))),
        (L1_FEE_RECIPIENT, l1_cost),
        (OPERATOR_FEE_RECIPIENT, operator_fee),
    ] {
        host.state_mut().account(&recipient)?.add_balance(amount);
    }
    Ok(result)
}

/// Executes a Mantle deposit: BVM_ETH first, then OP's deposit with op-geth's gates; one that
/// fails inside the EVM keeps its changes and logs at its actual gas, one that fails before it
/// keeps its nonce bump, its MNT mint and its BVM_ETH mint at its gas limit.
pub fn execute_deposit(req: TxRequest<'_, '_, OpEvmTypes, MantleDeposit>, (): ()) -> HandlerResult<OpTxResult> {
    let host = req.host;
    let tx = req.tx.inner();
    match run_deposit(host, tx) {
        Ok(mut result) => {
            if !result.status {
                result.ext.failed_deposit = true;
            }
            Ok(result)
        }
        Err(error @ (HandlerError::Database(_) | HandlerError::Fatal(_))) => Err(error),
        Err(_) => failed_deposit(host, tx),
    }
}

fn run_deposit(host: &mut OpEvm<'_>, deposit: &MantleDeposit) -> HandlerResult<OpTxResult> {
    let tx = &deposit.deposit;
    // (Mantle has Regolith from genesis)
    if tx.is_system_transaction {
        return Err(OpTransactionError::DepositSystemTxPostRegolith.into());
    }
    let caller = tx.from;
    let (intrinsic, floor_gas) =
        ethereum::intrinsic_and_floor_gas(host.version(), caller, tx.to, &tx.input, 0, 0, tx.value);
    ethereum::validate_intrinsic_gas(tx.gas_limit, intrinsic, 0)?;
    ethereum::validate_floor_gas(tx.gas_limit, floor_gas)?;

    // BVM_ETH: the mint and the move
    super::bvm_eth::process_eth_deposit(host, deposit, caller, false).map_err(|e| invalid(e.into()))?;

    // the MNT mint and the nonce
    let balance_check = host.feature(EvmFeatures::BALANCE_CHECK);
    let (sender_nonce, balance) = {
        let mut sender = host.state_mut().account(&caller)?;
        let mut balance = sender.balance().saturating_add(tx.mint);
        if !balance_check {
            balance = balance.max(tx.value);
        }
        sender.set_balance(balance);
        sender.warm();
        let nonce = sender.nonce();
        sender.bump_nonce();
        (nonce, balance)
    };
    // op-geth's gates: EIP-3860 for creations (Shanghai's rules: from Skadi), and the MNT value
    // after the mint
    if tx.to.is_create() && host.feature(EvmFeatures::EIP3860_TX) && tx.input.len() > host.version().max_initcode_size {
        return Err(invalid(MantleTransactionError::CreateInitCodeSizeLimit));
    }
    if balance_check && balance < tx.value {
        return Err(OpTransactionError::LackOfFundForMaxFee { fee: tx.value, balance }.into());
    }
    apply_proxy_owner_upgrade(host)?;
    ethereum::warm_base_accounts(host, tx.to);

    let execution_gas_limit = tx.gas_limit - intrinsic;
    *host.tx_env_mut() = TxEnvExt {
        origin: caller,
        gas_price: U256::ZERO,
        chain_id: U256::from(host.version().chain_id),
        ..TxEnvExt::default()
    };
    let mut tx_gas = GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, 0);
    let frame = ethereum::prepare_initial_frame(host, caller, sender_nonce, tx.to, &tx.input, tx.value, &mut tx_gas)?;
    let mut result = ethereum::execute_initial_frame(host, frame, &mut tx_gas, execution_gas_limit, 0)?;
    // deposits get no refund on Mantle
    result.gas.set_refunded(0);
    ethereum::finalize_gas(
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
    )
}

fn failed_deposit(host: &mut OpEvm<'_>, deposit: &MantleDeposit) -> HandlerResult<OpTxResult> {
    let tx = &deposit.deposit;
    host.state_mut().clear_transaction_state();
    // (the mint first: before the BVM_ETH mint upgrade a creation's target is at the unbumped nonce)
    super::bvm_eth::process_eth_deposit(host, deposit, tx.from, true).map_err(|e| HandlerError::Fatal(evm2::AnyError::new(e)))?;
    {
        let mut sender = host.state_mut().account(&tx.from)?;
        sender.bump_nonce();
        sender.add_balance(tx.mint);
    }
    Ok(TxResultExt {
        status: false,
        total_gas_spent: tx.gas_limit,
        stop: InstrStop::OutOfGas,
        ext: op_revm::OpTxResultExt { failed_deposit: true, cip64_base_fee: None },
        ..TxResultExt::default()
    })
}
