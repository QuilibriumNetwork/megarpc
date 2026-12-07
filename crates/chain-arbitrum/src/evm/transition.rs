//! A transaction's state transition: the Arbitrum geth fork's `TransitionDb` (geth v1.10.21's,
//! LGPL-3.0) with Nitro v2.0.8's hooks in it (`arbos/tx_processor.go`):
//!
//! 1. `StartTxHook`: deposits, internal transactions and retryable submissions end here; a retry
//!    takes its call value from the ticket's escrow and is given its prepaid gas;
//! 2. the tip is dropped before ArbOS 9 and for delayed messages (`DropTip`);
//! 3. geth's checks and gas purchase (nonce and sender code only for signed kinds);
//! 4. intrinsic gas, then `GasChargingHook`: the L1 poster's cost in L2 gas, and a hold on gas past
//!    the per-block limit;
//! 5. the call or create;
//! 6. the refund (the held gas back, then up to a fifth of the gas past the poster's), the
//!    sender's unused gas back, the tip to the network fee account;
//! 7. `EndTxHook`: the fees minted to the network, infrastructure and L1 pricer accounts — or a
//!    retry's refunds and its ticket deleted or its value back in escrow.

use alloy_consensus::Transaction as _;
use alloy_eips::Encodable2718;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use alloy_sol_types::{SolEvent, sol};
use evm2::ethereum::{
    InitialFrame, execute_initial_frame, prepare_initial_frame, warm_access_list, warm_base_accounts,
};
use evm2::interpreter::{GasTracker, InstrStop};
use evm2::registry::{HandlerError, HandlerResult, TxRequest};
use evm2::{EvmFeatures, TxResult, TxResultExt};

use super::{ArbEvmTypes, ArbTxResultExt, internal};
use crate::arbos::pricing::L1_PRICER_FUNDS_POOL_ADDRESS;
use crate::arbos::retryables::{RETRYABLE_LIFETIME_SECONDS, escrow_address, submission_fee};
use crate::arbos::{ArbError, ArbosState, Ctx, Move};
use crate::precompiles::ARB_RETRYABLE_TX;
use crate::tx::{ARBOS_ADDRESS, ArbTxEnvelope, TxRetry, TxSubmitRetryable};

type Evm<'a> = evm2::Evm<'a, ArbEvmTypes>;

const TX_GAS: u64 = 21_000;
const TX_GAS_CONTRACT_CREATION: u64 = 53_000;
const TX_DATA_ZERO_GAS: u64 = 4;
const TX_DATA_NON_ZERO_GAS: u64 = 16;
const TX_ACCESS_LIST_ADDRESS_GAS: u64 = 2_400;
const TX_ACCESS_LIST_STORAGE_KEY_GAS: u64 = 1_900;
/// EIP-7702's intrinsic gas per authorization (`CallNewAccountGas`).
const TX_AUTH_TUPLE_GAS: u64 = 25_000;
/// EIP-7623's calldata floor: a base and a price per token (a zero byte is one, others four).
const TX_FLOOR_BASE_GAS: u64 = 21_000;
const TX_FLOOR_PER_TOKEN: u64 = 10;
/// EIP-3529's refund quotient (London).
const REFUND_QUOTIENT: u64 = 5;

sol! {
    event TicketCreated(bytes32 indexed ticketId);
    event RedeemScheduled(
        bytes32 indexed ticketId,
        bytes32 indexed retryTxHash,
        uint64 indexed sequenceNum,
        uint64 donatedGas,
        address gasDonor,
        uint256 maxRefund,
        uint256 submissionFeeRefund
    );
}

/// Why a transaction can't be in a block (geth's consensus errors), or ArbOS broke.
#[derive(Debug, thiserror::Error)]
pub enum ArbTxError {
    #[error("{0}")]
    Invalid(String),
    #[error("ArbOS: {0}")]
    ArbOs(#[from] ArbError),
}

fn invalid(message: impl Into<String>) -> HandlerError {
    HandlerError::external(ArbTxError::Invalid(message.into()))
}

fn arbos(error: ArbError) -> HandlerError {
    HandlerError::external(ArbTxError::ArbOs(error))
}

/// ArbOS work the system does for a transaction must succeed (`Restrict`).
fn restrict<T>(result: Result<T, ArbError>) -> HandlerResult<T> {
    result.map_err(arbos)
}

/// `takeFunds`: takes up to `take` from `pool`, returning what it took.
pub fn take_funds(pool: &mut U256, take: U256) -> U256 {
    if *pool < take {
        std::mem::take(pool)
    } else {
        *pool -= take;
        take
    }
}

/// geth's `Message` for a transaction (`AsMessage` at the block's base fee).
#[derive(Debug, Clone)]
struct Msg {
    to: TxKind,
    nonce: u64,
    value: U256,
    gas: u64,
    /// The effective price: `min(tip + base fee, fee cap)`.
    gas_price: U256,
    gas_fee_cap: U256,
    gas_tip_cap: U256,
    data: Bytes,
    access_list: Option<AccessList>,
    /// EIP-7702's authorizations (a set-code transaction's, possibly none).
    authorizations: Option<Vec<alloy_eips::eip7702::SignedAuthorization>>,
    /// Arbitrum kinds no key signed: no nonce or sender code check.
    is_fake: bool,
}

impl Msg {
    fn of(tx: &ArbTxEnvelope, base_fee: U256) -> HandlerResult<Self> {
        let (gas_fee_cap, gas_tip_cap, is_fake) = match tx {
            ArbTxEnvelope::Legacy(t) => (U256::from(t.tx().gas_price), U256::from(t.tx().gas_price), false),
            ArbTxEnvelope::Eip2930(t) => (U256::from(t.tx().gas_price), U256::from(t.tx().gas_price), false),
            ArbTxEnvelope::Eip1559(t) => {
                (U256::from(t.tx().max_fee_per_gas), U256::from(t.tx().max_priority_fee_per_gas), false)
            }
            ArbTxEnvelope::Eip7702(t) => {
                (U256::from(t.tx().max_fee_per_gas), U256::from(t.tx().max_priority_fee_per_gas), false)
            }
            ArbTxEnvelope::Eip4844(_) => return Err(invalid("blob transactions aren't supported")),
            ArbTxEnvelope::Unsigned(t) => (t.gas_fee_cap, U256::ZERO, false),
            ArbTxEnvelope::Contract(t) => (t.gas_fee_cap, U256::ZERO, true),
            ArbTxEnvelope::Retry(t) => (t.gas_fee_cap, U256::ZERO, true),
            ArbTxEnvelope::SubmitRetryable(t) => (t.gas_fee_cap, U256::ZERO, true),
            ArbTxEnvelope::Deposit(_) | ArbTxEnvelope::Internal(_) => (U256::ZERO, U256::ZERO, true),
        };
        let (to, data) = match tx {
            ArbTxEnvelope::SubmitRetryable(t) => (TxKind::Call(ARB_RETRYABLE_TX), t.calldata()),
            _ => (tx.kind(), tx.input().clone()),
        };
        let nonce = match tx {
            ArbTxEnvelope::Contract(_) | ArbTxEnvelope::SubmitRetryable(_) | ArbTxEnvelope::Deposit(_) => 0,
            _ => tx.nonce(),
        };
        Ok(Self {
            to,
            nonce,
            value: tx.value(),
            gas: tx.gas_limit(),
            gas_price: (gas_tip_cap.saturating_add(base_fee)).min(gas_fee_cap),
            gas_fee_cap,
            gas_tip_cap,
            data,
            access_list: tx.access_list().cloned(),
            authorizations: match tx {
                ArbTxEnvelope::Eip7702(t) => Some(t.tx().authorization_list.clone()),
                _ => None,
            },
            is_fake,
        })
    }
}

/// geth v1.10.21's `IntrinsicGas` (Homestead and Istanbul rules, Berlin's access lists).
/// Shanghai's (EIP-3860) initcode charge per word, and its limit: twice the code size limit, the
/// default 24,576 bytes on Arbitrum One (the geth fork's `MaxInitCodeSize`).
const INIT_CODE_WORD_GAS: u64 = 2;
const MAX_INIT_CODE_SIZE: usize = 2 * 24_576;

fn intrinsic_gas(
    data: &[u8],
    access_list: Option<&AccessList>,
    authorizations: usize,
    create: bool,
    shanghai: bool,
) -> HandlerResult<u64> {
    let mut gas = if create { TX_GAS_CONTRACT_CREATION } else { TX_GAS };
    let non_zero = data.iter().filter(|b| **b != 0).count() as u64;
    let zero = data.len() as u64 - non_zero;
    let overflow = || invalid("gas uint64 overflow");
    gas = non_zero.checked_mul(TX_DATA_NON_ZERO_GAS).and_then(|g| gas.checked_add(g)).ok_or_else(overflow)?;
    gas = zero.checked_mul(TX_DATA_ZERO_GAS).and_then(|g| gas.checked_add(g)).ok_or_else(overflow)?;
    if create && shanghai {
        let words = (data.len() as u64).div_ceil(32);
        gas = words.checked_mul(INIT_CODE_WORD_GAS).and_then(|g| gas.checked_add(g)).ok_or_else(overflow)?;
    }
    if let Some(list) = access_list {
        gas += list.len() as u64 * TX_ACCESS_LIST_ADDRESS_GAS;
        gas += list.storage_keys_count() as u64 * TX_ACCESS_LIST_STORAGE_KEY_GAS;
    }
    gas =
        (authorizations as u64).checked_mul(TX_AUTH_TUPLE_GAS).and_then(|g| gas.checked_add(g)).ok_or_else(overflow)?;
    Ok(gas)
}

/// EIP-7623's floor (Prague's `FloorDataGas`): 21,000 and 10 a token of the calldata.
fn floor_data_gas(data: &[u8]) -> HandlerResult<u64> {
    let non_zero = data.iter().filter(|b| **b != 0).count() as u64;
    let tokens = (data.len() as u64 - non_zero)
        .checked_add(non_zero.checked_mul(4).ok_or_else(|| invalid("gas uint64 overflow"))?);
    tokens
        .and_then(|t| t.checked_mul(TX_FLOOR_PER_TOKEN))
        .and_then(|g| g.checked_add(TX_FLOOR_BASE_GAS))
        .ok_or_else(|| invalid("gas uint64 overflow"))
}

/// An authorization as evm2 applies it, its authority recovered as geth's `Authority` does
/// (y-parity 0 or 1, a low `s`).
struct Authorization<'a> {
    inner: &'a alloy_eips::eip7702::SignedAuthorization,
    authority: Option<Address>,
}

impl evm2::ethereum::eip7702::Eip7702Authorization for Authorization<'_> {
    fn chain_id(&self) -> U256 {
        self.inner.chain_id
    }

    fn nonce(&self) -> u64 {
        self.inner.nonce
    }

    fn address(&self) -> Address {
        self.inner.address
    }

    fn authority(&self) -> Option<Address> {
        self.authority
    }
}

/// A transaction's outcome.
fn outcome(
    status: bool,
    gas_used: u64,
    output: Bytes,
    created: Option<Address>,
    poster_gas: u64,
) -> TxResult<ArbEvmTypes> {
    TxResultExt {
        status,
        total_gas_spent: gas_used,
        refunded: 0,
        floor_gas: 0,
        stop: if status { InstrStop::Stop } else { InstrStop::Revert },
        output,
        created_address: created,
        ext: ArbTxResultExt { gas_used_for_l1: poster_gas },
        ..TxResultExt::default()
    }
}

/// A transaction `StartTxHook` ended: it failed with `error` (its state changes kept), or did
/// what it does.
fn ended(error: Option<String>, gas_used: u64, output: Bytes) -> HandlerResult<TxResult<ArbEvmTypes>> {
    if let Some(error) = &error {
        tracing::debug!(%error, "transaction failed in ArbOS");
    }
    Ok(outcome(error.is_none(), gas_used, output, None, 0))
}

pub fn prepare(_req: &mut TxRequest<'_, '_, ArbEvmTypes, ArbTxEnvelope>) -> HandlerResult<()> {
    Ok(())
}

pub fn execute(req: TxRequest<'_, '_, ArbEvmTypes, ArbTxEnvelope>, (): ()) -> HandlerResult<TxResult<ArbEvmTypes>> {
    let from = req.tx.signer();
    let tx: &ArbTxEnvelope = req.tx.inner();
    let host: &mut Evm<'_> = req.host;
    let mut base_fee = host.block().basefee;
    let coinbase = host.block().beneficiary;
    let msg = Msg::of(tx, base_fee)?;
    // A call (`eth_call`: evm2's base fee check off) offering no fee runs as geth's `NoBaseFee`
    // runs it, on a zero base fee, so no fee rule applies to it. Block execution keeps the check.
    if !host.version().feature(EvmFeatures::BASE_FEE_CHECK) && msg.gas_fee_cap.is_zero() && msg.gas_tip_cap.is_zero() {
        let mut block = *host.block();
        block.basefee = U256::ZERO;
        host.set_block(block);
        base_fee = U256::ZERO;
    }

    // A new transaction processor: ArbOS's version and L1 block number as the transaction starts,
    // and whether the block collects tips now (ArbOS 9's sequencer blocks, and ArbOS 60's when the
    // chain owner turns it on).
    let (version, l1_block_number, collect_tips) = {
        let mut ctx = Ctx::system(host);
        let state = restrict(ArbosState::open(&mut ctx))?;
        let collect = restrict(state.collects_tips(&mut ctx, coinbase))?;
        (state.version, restrict(state.blockhashes().l1_block_number(&mut ctx))?, collect)
    };
    // What ArbOS left empty in the block's last transaction and EIP-161 then deleted: deleted in
    // this block (see `evm::host`).
    for address in std::mem::take(&mut host.ext_mut().left_empty) {
        if host.state_mut().account(&address)?.get().is_none() {
            host.ext_mut().deleted_in_block.insert(address);
        }
    }
    {
        let ext = host.ext_mut();
        ext.reset_for_tx();
        ext.arbos_version = version;
        ext.top_tx_type = Some(alloy_eips::Typed2718::ty(tx));
    }
    // GASPRICE (`GasPriceOp`): the base fee from ArbOS 3. ArbOS 9, which collected tips, alone gave
    // the price paid; from 10 it's the base fee again, and from 60 the price paid when tips are
    // collected (re-read at each GASPRICE: `opcodes::arb_gasprice`).
    let gas_price_op = match version {
        0..3 | 9 => msg.gas_price,
        60.. if collect_tips => msg.gas_price,
        _ => base_fee,
    };
    let chain_id = U256::from(host.version().chain_id);
    *host.tx_env_mut() = evm2::env::TxEnvExt {
        origin: from,
        gas_price: gas_price_op,
        chain_id,
        ext: super::ArbTxEnvExt { l1_block_number, effective_gas_price: msg.gas_price },
        ..Default::default()
    };

    // StartTxHook.
    match tx {
        ArbTxEnvelope::Deposit(deposit) => {
            // Not recorded: the indexer counts a deposit's mint and value itself.
            let mut ctx = Ctx::new(host, crate::arbos::Burner::system());
            restrict(ctx.mint(from, deposit.value))?;
            // A listed deposit's value goes to the filtered funds' recipient (ArbOS 60 on), and it
            // fails.
            let state = restrict(ArbosState::open(&mut ctx))?;
            if restrict(state.is_filtered(&mut ctx, tx.hash()))? {
                let recipient = restrict(state.effective_filtered_funds_recipient(&mut ctx))?;
                restrict(ctx.transfer(Some(from), Some(recipient), deposit.value))?;
                return ended(Some("filtered transaction".into()), 0, Bytes::new());
            }
            // `core.Transfer`: the deposit was just minted.
            restrict(ctx.transfer(Some(from), Some(deposit.to), deposit.value))?;
            return ended(None, 0, Bytes::new());
        }
        ArbTxEnvelope::Internal(internal_tx) => {
            if from != ARBOS_ADDRESS {
                return ended(Some("internal tx not from arbAddress".into()), 0, Bytes::new());
            }
            return match internal::apply(host, &internal_tx.data) {
                Ok(()) => ended(None, 0, Bytes::new()),
                Err(ArbError::Fatal(e)) => Err(arbos(ArbError::Fatal(e))),
                Err(e) => ended(Some(e.to_string()), 0, Bytes::new()),
            };
        }
        ArbTxEnvelope::SubmitRetryable(submit) => return submit_retryable(host, submit, tx.hash(), chain_id),
        ArbTxEnvelope::Retry(retry) => {
            let mut ctx = Ctx::system(host);
            let escrow = escrow_address(retry.ticket_id);
            if let Err(e) = ctx.transfer(Some(escrow), Some(retry.from), retry.value) {
                return ended(Some(e.to_string()), 0, Bytes::new());
            }
            restrict(ctx.mint(retry.from, base_fee * U256::from(retry.gas)))?;
            drop(ctx);
            let ext = host.ext_mut();
            ext.current_retryable = Some(retry.ticket_id);
            ext.current_refund_to = Some(retry.refund_to);
        }
        _ => {}
    }

    // From ArbOS 60 the transaction's gas is recorded by resource (`crate::multigas`): its
    // multi-dimensional refund and the multi-gas model's backlogs use the record.
    host.ext_mut().multigas.start(version >= 60);

    // DropTip: the price lowered to the base fee unless the block collects tips.
    let mut gas_price = msg.gas_price;
    let mut gas_tip_cap = msg.gas_tip_cap;
    if !collect_tips && gas_price > base_fee {
        gas_price = base_fee;
        gas_tip_cap = U256::ZERO;
    }

    // preCheck and buyGas. A call skips the nonce and sender checks (geth's fake messages, as
    // `eth_call` makes them; evm2's checks turned off).
    {
        let (nonce_check, eoa_check) =
            (host.version().feature(EvmFeatures::NONCE_CHECK), host.version().feature(EvmFeatures::EIP3607));
        let mut sender = host.state_mut().account(&from)?;
        if !msg.is_fake {
            let nonce = sender.nonce();
            if nonce_check {
                if nonce < msg.nonce {
                    return Err(invalid(format!("nonce too high: address {from}, tx: {} state: {nonce}", msg.nonce)));
                }
                if nonce > msg.nonce {
                    return Err(invalid(format!("nonce too low: address {from}, tx: {} state: {nonce}", msg.nonce)));
                }
                if nonce == u64::MAX {
                    return Err(invalid(format!("nonce has max value: address {from}")));
                }
            }
            // A delegated account (EIP-7702) still sends as an EOA.
            if eoa_check && !sender.is_empty_code_hash() && !sender.load_code()?.is_eip7702() {
                return Err(invalid(format!("sender not an eoa: address {from}")));
            }
        }
    }
    if msg.gas_fee_cap < gas_tip_cap {
        return Err(invalid(format!("max priority fee per gas higher than max fee per gas: address {from}")));
    }
    if msg.gas_fee_cap < base_fee {
        return Err(invalid(format!(
            "max fee per gas less than block base fee: address {from}, maxFeePerGas: {} baseFee: {base_fee}",
            msg.gas_fee_cap
        )));
    }
    if msg.authorizations.as_ref().is_some_and(Vec::is_empty) {
        return Err(invalid(format!("EIP-7702 transaction with empty auth list (sender {from})")));
    }
    let gas_limit = msg.gas;
    let gas_cost = U256::from(gas_limit) * gas_price;
    {
        let mut sender = host.state_mut().account(&from)?;
        let balance_check = U256::from(gas_limit).saturating_mul(msg.gas_fee_cap).saturating_add(msg.value);
        let balance = sender.balance();
        if balance < balance_check {
            return Err(invalid(format!(
                "insufficient funds for gas * price + value: address {from} have {balance} want {balance_check}"
            )));
        }
        sender.set_balance(balance - gas_cost);
    }
    host.ext_mut().moves.push(Move { from: Some(from), to: None, amount: gas_cost });
    let mut gas = gas_limit;

    let create = msg.to.is_create();
    // Shanghai from ArbOS 11 (the geth fork's `IsShanghai`).
    let shanghai = version >= 11;
    let authorizations = msg.authorizations.as_ref().map_or(0, Vec::len);
    let intrinsic = intrinsic_gas(&msg.data, msg.access_list.as_ref(), authorizations, create, shanghai)?;
    if gas < intrinsic {
        return Err(invalid(format!("intrinsic gas too low: have {gas}, want {intrinsic}")));
    }
    gas -= intrinsic;
    let mut record = crate::multigas::intrinsic(&msg.data, msg.access_list.as_ref(), authorizations, create, shanghai);
    // EIP-7623's floor: Prague's (the block's context from ArbOS 40) when ArbOS turns it on.
    let floor = if host.block().ext.arbos >= 40 && {
        let mut ctx = Ctx::system(host);
        let state = restrict(ArbosState::open(&mut ctx))?;
        restrict(state.calldata_price_increase(&mut ctx))?
    } {
        floor_data_gas(&msg.data)?
    } else {
        0
    };
    if gas_limit < floor {
        return Err(invalid(format!("insufficient gas for floor data gas cost: have {gas_limit}, want {floor}")));
    }

    // GasChargingHook.
    let (tip_recipient, poster_gas, poster_fee, compute_hold) = {
        let encoded = tx.encoded_2718();
        let mut ctx = Ctx::system(host);
        let state = restrict(ArbosState::open(&mut ctx))?;
        let tip_recipient = state.network_fee_account(&mut ctx).unwrap_or_default();
        let l1 = state.l1_pricing();
        let level = restrict(state.brotli_compression_level(&mut ctx))?;
        let (poster_cost, units) =
            restrict(l1.poster_info(&mut ctx, &encoded, alloy_eips::Typed2718::ty(tx), coinbase, level))?;
        if units > 0 {
            restrict(l1.add_to_units_since_update(&mut ctx, units))?;
        }
        let mut poster_gas = 0;
        let mut poster_fee = U256::ZERO;
        // From ArbOS 60 the poster's cost in gas at the price paid when tips are collected.
        let price = if version >= 60 && collect_tips && !gas_price.is_zero() { gas_price } else { base_fee };
        if !base_fee.is_zero() {
            poster_gas = u64::try_from(poster_cost / price).unwrap_or(u64::MAX);
            poster_fee = price * U256::from(poster_gas);
        }
        if gas < poster_gas {
            return Err(invalid(format!(
                "intrinsic gas too low: have {gas} after intrinsic gas, want {poster_gas} for L1 ({units} units, {} bytes, cost {poster_cost})",
                encoded.len()
            )));
        }
        gas -= poster_gas;
        // The compute a transaction may use: the per-block limit, and from ArbOS 50 the
        // per-transaction limit less the intrinsic gas.
        let available = if state.version >= 50 {
            state.l2_pricing().per_tx_gas_limit(&mut ctx).unwrap_or_default().saturating_sub(intrinsic)
        } else {
            state.l2_pricing().per_block_gas_limit(&mut ctx).unwrap_or_default()
        };
        let mut hold = 0;
        if gas > available {
            hold = gas - available;
            gas = available;
        }
        (tip_recipient, poster_gas, poster_fee, hold)
    };
    {
        let ext = host.ext_mut();
        ext.poster_fee = poster_fee;
        ext.poster_gas = poster_gas;
        ext.compute_hold_gas = compute_hold;
    }
    record.add(crate::multigas::SINGLE_DIM, poster_gas);

    if !msg.value.is_zero() && host.state_mut().account(&from)?.balance() < msg.value {
        return Err(invalid(format!("insufficient funds for transfer: address {from}")));
    }
    if shanghai && create && msg.data.len() > MAX_INIT_CODE_SIZE {
        return Err(invalid(format!(
            "max initcode size exceeded: code size {} limit {MAX_INIT_CODE_SIZE}",
            msg.data.len()
        )));
    }

    // PrepareAccessList (Berlin): the sender, the recipient, the precompiles and the list.
    host.state_mut().account(&from)?.warm();
    warm_base_accounts(host, msg.to);
    if let Some(list) = &msg.access_list {
        warm_access_list(host, list);
    }

    // A listed transaction (ArbOS 60 on) runs nothing: its nonce goes up and its gas is gone.
    let filtered = version >= 60 && {
        let mut ctx = Ctx::system(host);
        let state = restrict(ArbosState::open(&mut ctx))?;
        restrict(state.is_filtered(&mut ctx, tx.hash()))?
    };

    // The call or create; geth bumps the sender's nonce either way, before the frame.
    let nonce = {
        let mut sender = host.state_mut().account(&from)?;
        let nonce = sender.nonce();
        sender.set_nonce(nonce.wrapping_add(1));
        nonce
    };
    let forced = forced_revert_gas(host.version().chain_id, tx.hash());
    let (success, refund_counter, output, created_address) = if filtered {
        // All its remaining gas is computation.
        record.add(crate::multigas::COMPUTATION, gas);
        gas = 0;
        (false, 0, Bytes::new(), None)
    } else if let Some(used) = forced {
        // Its call doesn't run: it reverts having used the recorded gas beyond the base 21,000, as
        // computation; the nonce is up already.
        let charge = used.saturating_sub(21_000).min(gas);
        record.add(crate::multigas::COMPUTATION, charge);
        gas -= charge;
        (false, 0, Bytes::new(), None)
    } else {
        // EIP-7702: the authorizations, after the nonce, their refunds kept whatever the call
        // does.
        let mut auth_refund = 0;
        if let Some(list) = &msg.authorizations {
            use evm2::ethereum::eip7702::{AuthRefunds, apply_auth_list};
            let mut refunds = AuthRefunds::new(host.version());
            let chain_id = host.version().chain_id;
            let list = list.iter().map(|inner| Authorization { inner, authority: inner.recover_authority().ok() });
            apply_auth_list(host, chain_id, list, &mut refunds)?;
            auth_refund = refunds.execution_refund;
        }
        let mut tx_gas = GasTracker::new_with_execution_gas_and_reservoir(gas, 0);
        host.ext_mut().multigas.enter();
        let frame: InitialFrame<ArbEvmTypes> =
            prepare_initial_frame(host, from, nonce, msg.to, &msg.data, msg.value, &mut tx_gas)?;
        let result = execute_initial_frame(host, frame, &mut tx_gas, gas, 0)?;
        // A deployed contract's code is storage growth, 200 gas a byte (`initNewContract`).
        if host.ext().multigas.is_on()
            && create
            && result.is_success()
            && let Some(address) = result.created_address
        {
            let code = host.state_mut().code_untracked(&address)?;
            let deposit = (code.original_byte_slice().len() as u64).saturating_mul(200);
            host.ext_mut().multigas.record(crate::multigas::STORAGE_GROWTH, deposit);
        }
        let top = host.ext_mut().multigas.leave(gas - result.gas.remaining());
        record.merge(&top);
        gas = result.gas.remaining();
        let refund_counter = u64::try_from(result.gas.refunded().max(0)).unwrap_or(0).saturating_add(auth_refund);
        (result.is_success(), refund_counter, result.output, result.created_address)
    };

    // refundGas: the held gas back, then the refund on the gas past the poster's.
    gas += compute_hold;
    let used = gas_limit - gas;
    let mut refunded = 0;
    if poster_gas < used {
        refunded = ((used - poster_gas) / REFUND_QUOTIENT).min(refund_counter);
        gas += refunded;
    }
    // EIP-7623: at least the floor is used; the record's part of it beyond its gas is calldata.
    if let Some(short) = floor.checked_sub(gas_limit - gas) {
        if short > 0 {
            let counted = record.total().saturating_sub(refunded);
            record.add(crate::multigas::L2_CALLDATA, floor.saturating_sub(counted));
        }
        gas -= short;
    }
    let refund = U256::from(gas) * gas_price;
    host.state_mut().account(&from)?.add_balance(refund);
    let gas_used = gas_limit - gas;
    let effective_tip = gas_tip_cap.min(msg.gas_fee_cap - base_fee);
    // From ArbOS 60 the tip is on compute gas only (the poster gas pays its own way).
    let tipped_gas = if version >= 60 { gas_used.saturating_sub(poster_gas) } else { gas_used };
    let tip = U256::from(tipped_gas) * effective_tip;
    host.state_mut().account(&tip_recipient)?.add_balance(tip);
    let ext = host.ext_mut();
    for (to, amount) in [(from, refund), (tip_recipient, tip)] {
        if !amount.is_zero() {
            ext.moves.push(Move { from: None, to: Some(to), amount });
        }
    }

    let record = host.ext().multigas.is_on().then_some(record);
    host.ext_mut().tx_multigas = record;
    end_tx_hook(host, tx, from, &msg, version, gas, success, record.as_ref())?;

    let created = if create && success { created_address } else { None };
    Ok(outcome(success, gas_used, output, created, poster_gas))
}

/// The two Arbitrum Sepolia transactions whose outcome Nitro forces rather than executes (the
/// Arbitrum geth fork's `RevertedTxGasUsed`): each reverts having used this much gas (intrinsic and
/// L1 gas aside).
const FORCED_REVERTS: [(u64, B256, u64); 2] = [
    (421_614, alloy_primitives::b256!("0x58df300a7f04fe31d41d24672786cbe1c58b4f3d8329d0d74392d814dd9f7e40"), 45_174),
    (421_614, alloy_primitives::b256!("0xe22b6570bd5e539adb0363602edfc2ceeb979802d7697dcd3b203d2d734176da"), 45_174),
];

fn forced_revert_gas(chain_id: u64, hash: B256) -> Option<u64> {
    FORCED_REVERTS.iter().find(|(chain, h, _)| *chain == chain_id && *h == hash).map(|(_, _, gas)| *gas)
}

/// The multi-dimensional cost of `record`: each kind's gas at its current fee, or at
/// `block_base_fee` for single-dimensional gas and kinds without a fee.
fn multi_dimensional_cost(
    ctx: &mut Ctx<'_>,
    state: &ArbosState,
    record: &crate::multigas::MultiGas,
    block_base_fee: U256,
) -> HandlerResult<U256> {
    let mut cost = U256::ZERO;
    for kind in 0..crate::multigas::KINDS {
        let fee = restrict(state.l2_pricing().current_resource_fee(ctx, kind as u64))?;
        let fee = if kind == crate::multigas::SINGLE_DIM || fee.is_zero() { block_base_fee } else { fee };
        cost = cost.saturating_add(U256::from(record.get(kind)).saturating_mul(fee));
    }
    Ok(cost)
}

/// Whether the multi-dimensional refund is computed: at ArbOS 60 always, from 61 in the multi-gas
/// model; and its cost, with the block base fee it uses (at 60 the stored L2 base fee, from 61 the
/// header's).
fn refund_cost(
    ctx: &mut Ctx<'_>,
    state: &ArbosState,
    record: Option<&crate::multigas::MultiGas>,
    header_base_fee: U256,
) -> HandlerResult<Option<U256>> {
    let Some(record) = record else { return Ok(None) };
    let computed = state.version == 60
        || (state.version > 60
            && restrict(state.l2_pricing().model(ctx, state.version))?
                == crate::arbos::pricing::PricingModel::MultiGas);
    if !computed {
        return Ok(None);
    }
    let block_base_fee =
        if state.version == 60 { restrict(state.l2_pricing().base_fee(ctx))? } else { header_base_fee };
    multi_dimensional_cost(ctx, state, record, block_base_fee).map(Some)
}

/// `EndTxHook`; `record` is the transaction's gas by resource (ArbOS 60 on).
#[allow(clippy::too_many_arguments)]
fn end_tx_hook(
    host: &mut Evm<'_>,
    tx: &ArbTxEnvelope,
    from: Address,
    msg: &Msg,
    version: u64,
    gas_left: u64,
    success: bool,
    record: Option<&crate::multigas::MultiGas>,
) -> HandlerResult<()> {
    let base_fee = host.block().basefee;
    let coinbase = host.block().beneficiary;
    let gas_used = msg.gas - gas_left;
    let poster_gas = host.ext().poster_gas;
    let mut poster_fee = host.ext().poster_fee;
    let mut ctx = Ctx::system(host);
    let state = restrict(ArbosState::open(&mut ctx))?;
    let network_fee_account = state.network_fee_account(&mut ctx).unwrap_or_default();

    if let ArbTxEnvelope::Retry(retry) = tx {
        let gas_refund = base_fee * U256::from(gas_left);
        if let Err(e) = ctx.transfer(Some(retry.from), None, gas_refund) {
            tracing::error!(error = %e, "geth didn't refund the retry's sender");
        }
        let mut max_refund = retry.max_refund;
        let refund_network_fee = |ctx: &mut Ctx<'_>, max_refund: &mut U256, amount: U256| {
            let to_refund_addr = take_funds(max_refund, amount);
            if let Err(e) = ctx.transfer(Some(network_fee_account), Some(retry.refund_to), to_refund_addr) {
                tracing::error!(error = %e, "network fee address doesn't have enough funds to give user refund");
            }
            if let Err(e) = ctx.transfer(Some(network_fee_account), Some(retry.from), amount - to_refund_addr) {
                tracing::error!(error = %e, "network fee address doesn't have enough funds to give user refund");
            }
        };
        if success {
            refund_network_fee(&mut ctx, &mut max_refund, retry.submission_fee_refund);
        } else {
            take_funds(&mut max_refund, retry.submission_fee_refund);
        }
        take_funds(&mut max_refund, base_fee * U256::from(gas_used));
        // From ArbOS 11 the unused gas's refund comes back from where its fee went: the
        // infrastructure fee account's share (the minimum base fee's, at most the base fee) and the
        // network fee account's rest (block 190,301,730's redeem: its refund all from the
        // infrastructure fee account at the minimum base fee). The order when the refund cap binds
        // is assumed.
        let infra_fee_account =
            if version >= 11 { restrict(state.infra_fee_account(&mut ctx))? } else { Address::ZERO };
        if infra_fee_account != Address::ZERO {
            let infra_fee = restrict(state.l2_pricing().min_base_fee(&mut ctx))?.min(base_fee);
            let infra_refund = (infra_fee * U256::from(gas_left)).min(gas_refund);
            let to_refund_addr = take_funds(&mut max_refund, infra_refund);
            if let Err(e) = ctx.transfer(Some(infra_fee_account), Some(retry.refund_to), to_refund_addr) {
                tracing::error!(error = %e, "infra fee address doesn't have enough funds to give user refund");
            }
            if let Err(e) = ctx.transfer(Some(infra_fee_account), Some(retry.from), infra_refund - to_refund_addr) {
                tracing::error!(error = %e, "infra fee address doesn't have enough funds to give user refund");
            }
            refund_network_fee(&mut ctx, &mut max_refund, gas_refund - infra_refund);
        } else {
            refund_network_fee(&mut ctx, &mut max_refund, gas_refund);
        }
        // The multi-dimensional refund: what the gas cost at the base fee beyond its cost by
        // resource, through the same refunds.
        if let Some(cost) = refund_cost(&mut ctx, &state, record, base_fee)? {
            let single = base_fee * U256::from(gas_used);
            if single > cost {
                refund_network_fee(&mut ctx, &mut max_refund, single - cost);
            }
        }
        if success {
            let _ = state.retryables().delete(&mut ctx, retry.ticket_id);
        } else {
            let escrow = escrow_address(retry.ticket_id);
            restrict(ctx.transfer(Some(retry.from), Some(escrow), retry.value))?;
        }
        restrict(state.l2_pricing().grow_backlog(&mut ctx, state.version, gas_used, record))?;
        return Ok(());
    }

    let total_cost = base_fee * U256::from(gas_used);
    // From ArbOS 60 the poster fee may be at a higher price than the base fee: the network's share
    // is the base fee on compute gas.
    let total_cost = if version >= 60 {
        total_cost.saturating_sub(base_fee * U256::from(poster_gas)) + poster_fee
    } else {
        total_cost
    };
    let mut compute_cost = match total_cost.checked_sub(poster_fee) {
        Some(cost) => cost,
        None => {
            tracing::error!(gas_used, %base_fee, %poster_fee, "total cost < poster cost");
            poster_fee = U256::ZERO;
            total_cost
        }
    };
    if version > 4 {
        let infra_fee_account = restrict(state.infra_fee_account(&mut ctx))?;
        if infra_fee_account != Address::ZERO {
            let infra_fee = restrict(state.l2_pricing().min_base_fee(&mut ctx))?.min(base_fee);
            let compute_gas = gas_used.saturating_sub(poster_gas);
            let infra_compute_cost = infra_fee * U256::from(compute_gas);
            restrict(ctx.mint(infra_fee_account, infra_compute_cost))?;
            // `BigSub` may go negative; nothing is minted then.
            compute_cost = compute_cost.saturating_sub(infra_compute_cost);
        }
    }
    if !compute_cost.is_zero() {
        restrict(ctx.mint(network_fee_account, compute_cost))?;
    }
    let poster_fee_destination = if version < 2 { coinbase } else { L1_PRICER_FUNDS_POOL_ADDRESS };
    restrict(ctx.mint(poster_fee_destination, poster_fee))?;
    if version >= 10 {
        restrict(state.l1_pricing().add_to_l1_fees_available(&mut ctx, poster_fee))?;
    }
    // The multi-dimensional refund, from the network fee account.
    if let Some(cost) = refund_cost(&mut ctx, &state, record, base_fee)? {
        let single = base_fee * U256::from(gas_used);
        if single > cost
            && let Err(e) = ctx.transfer(Some(network_fee_account), Some(from), single - cost)
        {
            tracing::error!(error = %e, "network fee account can't pay the multi-dimensional refund");
        }
    }
    if !msg.gas_price.is_zero() {
        let compute_gas = if gas_used > poster_gas {
            gas_used - poster_gas
        } else {
            tracing::error!(gas_used, poster_gas, "total gas used < poster gas component");
            gas_used
        };
        // The multi-gas model takes the record less the poster gas.
        let mut compute = record.copied();
        if let Some(compute) = &mut compute {
            let single = compute.get(crate::multigas::SINGLE_DIM).saturating_sub(poster_gas);
            compute.0[crate::multigas::SINGLE_DIM] = single;
        }
        restrict(state.l2_pricing().grow_backlog(&mut ctx, state.version, compute_gas, compute.as_ref()))?;
    }
    Ok(())
}

/// A retryable's submission (`StartTxHook` for `ArbitrumSubmitRetryableTx`): the deposit minted,
/// the submission fee paid, the call value escrowed, the ticket made, and — if the sender can pay
/// for it — its first redeem scheduled with the gas paid up front.
fn submit_retryable(
    host: &mut Evm<'_>,
    tx: &TxSubmitRetryable,
    ticket_id: B256,
    chain_id: U256,
) -> HandlerResult<TxResult<ArbEvmTypes>> {
    let base_fee = host.block().basefee;
    let now = u64::try_from(host.block().timestamp).unwrap_or(u64::MAX);
    let escrow = escrow_address(ticket_id);
    let from = tx.from;
    let mut ctx = Ctx::system(host);
    let state = restrict(ArbosState::open(&mut ctx))?;
    let network_fee_account = state.network_fee_account(&mut ctx).unwrap_or_default();
    // A listed submission (ArbOS 60 on): its refunds and ticket go to the filtered funds'
    // recipient, it schedules no redeem, and it fails.
    let filtered = restrict(state.is_filtered(&mut ctx, ticket_id))?;
    let (fee_refund_addr, beneficiary) = if filtered {
        let recipient = restrict(state.effective_filtered_funds_recipient(&mut ctx))?;
        (recipient, recipient)
    } else {
        (tx.fee_refund_addr, tx.beneficiary)
    };
    let filtered_error = || filtered.then(|| "filtered transaction".to_string());

    let mut available_refund = tx.deposit_value;
    take_funds(&mut available_refund, tx.retry_value);
    restrict(ctx.mint(from, tx.deposit_value))?;

    let balance_after_mint = restrict(ctx.host.balance(from))?;
    if balance_after_mint < tx.max_submission_fee {
        return ended(
            Some(format!(
                "insufficient funds for max submission fee: address {from} have {balance_after_mint} want {}",
                tx.max_submission_fee
            )),
            0,
            Bytes::new(),
        );
    }
    let submission_fee = submission_fee(tx.retry_data.len(), tx.l1_base_fee);
    if tx.max_submission_fee < submission_fee {
        return ended(
            Some(format!(
                "max submission fee {} is less than the actual submission fee {submission_fee}",
                tx.max_submission_fee
            )),
            0,
            Bytes::new(),
        );
    }
    if let Err(e) = ctx.transfer(Some(from), Some(network_fee_account), submission_fee) {
        return ended(Some(e.to_string()), 0, Bytes::new());
    }
    let withheld_submission_fee = take_funds(&mut available_refund, submission_fee);

    let submission_fee_refund = take_funds(&mut available_refund, tx.max_submission_fee - submission_fee);
    if let Err(e) = ctx.transfer(Some(from), Some(fee_refund_addr), submission_fee_refund) {
        tracing::error!(error = %e, "failed to transfer submissionFeeRefund");
    }

    if let Err(call_value_error) = ctx.transfer(Some(from), Some(escrow), tx.retry_value) {
        if let Err(e) = ctx.transfer(Some(network_fee_account), Some(from), submission_fee) {
            tracing::error!(error = %e, "failed to refund submissionFee");
        }
        if let Err(e) = ctx.transfer(Some(from), Some(fee_refund_addr), withheld_submission_fee) {
            tracing::error!(error = %e, "failed to refund withheldSubmissionFee");
        }
        return ended(Some(call_value_error.to_string()), 0, Bytes::new());
    }

    let timeout = now + RETRYABLE_LIFETIME_SECONDS;
    let retry_to = match tx.retry_to {
        TxKind::Call(to) => Some(to),
        TxKind::Create => None,
    };
    let ticket = restrict(state.retryables().create(
        &mut ctx,
        ticket_id,
        timeout,
        from,
        retry_to,
        tx.retry_value,
        beneficiary,
        &tx.retry_data,
    ))?;
    let created = TicketCreated { ticketId: ticket_id };
    let log = created.encode_log_data();
    ctx.host.emit(ARB_RETRYABLE_TX, log.topics().to_vec(), log.data);

    let balance = restrict(ctx.host.balance(from))?;
    let user_gas = tx.gas;
    let max_gas_cost = tx.gas_fee_cap * U256::from(user_gas);
    let max_fee_per_gas_too_low = tx.gas_fee_cap < base_fee;
    let ticket_output = Bytes::copy_from_slice(ticket_id.as_slice());
    if balance < max_gas_cost || user_gas < TX_GAS || max_fee_per_gas_too_low {
        // No auto-redeem: what it would have cost goes back.
        let gas_cost_refund = take_funds(&mut available_refund, max_gas_cost);
        if let Err(e) = ctx.transfer(Some(from), Some(fee_refund_addr), gas_cost_refund) {
            tracing::error!(error = %e, "failed to transfer gasCostRefund");
        }
        return ended(filtered_error(), 0, ticket_output);
    }

    let gas_cost = base_fee * U256::from(user_gas);
    // From ArbOS 11 the prepaid gas pays the infrastructure fee account its share (the minimum base
    // fee's) and the network fee account the rest, as a transaction's fees do.
    let infra_fee_account =
        if state.version >= 11 { restrict(state.infra_fee_account(&mut ctx))? } else { Address::ZERO };
    let mut network_cost = gas_cost;
    if infra_fee_account != Address::ZERO {
        let infra_fee = restrict(state.l2_pricing().min_base_fee(&mut ctx))?.min(base_fee);
        let infra_cost = (infra_fee * U256::from(user_gas)).min(gas_cost);
        if let Err(e) = ctx.transfer(Some(from), Some(infra_fee_account), infra_cost) {
            tracing::error!(error = %e, "failed to transfer gas cost to infrastructure fee account");
            return ended(None, 0, ticket_output);
        }
        network_cost -= infra_cost;
    }
    if let Err(e) = ctx.transfer(Some(from), Some(network_fee_account), network_cost) {
        tracing::error!(error = %e, "failed to transfer gas cost to network fee account");
        return ended(None, 0, ticket_output);
    }
    let withheld_gas_funds = take_funds(&mut available_refund, gas_cost);
    let gas_price_refund = tx.gas_fee_cap.saturating_sub(base_fee) * U256::from(tx.gas);
    let gas_price_refund = take_funds(&mut available_refund, gas_price_refund);
    if let Err(e) = ctx.transfer(Some(from), Some(fee_refund_addr), gas_price_refund) {
        tracing::error!(error = %e, "failed to transfer gasPriceRefund");
    }
    if filtered {
        return ended(filtered_error(), user_gas, ticket_output);
    }
    available_refund += withheld_gas_funds;
    available_refund += withheld_submission_fee;

    let retry: TxRetry = restrict(ticket.make_tx(
        &mut ctx,
        chain_id,
        0,
        base_fee,
        user_gas,
        fee_refund_addr,
        available_refund,
        submission_fee,
    ))?;
    restrict(ticket.increment_num_tries(&mut ctx))?;
    let scheduled = RedeemScheduled {
        ticketId: ticket_id,
        retryTxHash: retry.tx_hash(),
        sequenceNum: retry.nonce,
        donatedGas: user_gas,
        gasDonor: fee_refund_addr,
        maxRefund: available_refund,
        submissionFeeRefund: submission_fee,
    };
    let log = scheduled.encode_log_data();
    ctx.host.emit(ARB_RETRYABLE_TX, log.topics().to_vec(), log.data);
    ended(None, user_gas, ticket_output)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `eth_call` as megarpc's backend makes it (from the zero address, no fee, evm2's account and
    /// fee checks off) runs on the dev chain's genesis; as a transaction it's turned away, as
    /// geth turns it away.
    #[test]
    fn a_call_offering_no_fee_runs_as_geths_eth_call() {
        use alloy_consensus::{EthereumTxEnvelope, Signed, TxEip4844, TxLegacy};
        use alloy_primitives::Signature;
        use alloy_sol_types::SolCall;
        use evm2::evm::{AccountInfo, InMemoryDB};
        use reth_evm::{ConfigureEvm, Evm as _, EvmEnv as _};

        let spec = crate::genesis::dev_spec();
        let header = spec.first_state();
        let mut db = InMemoryDB::default();
        for (address, account) in &spec.inner.genesis.alloc {
            let code = account.code.clone().map(evm2::bytecode::Bytecode::new_raw);
            let code_hash = code.as_ref().map_or(alloy_primitives::KECCAK256_EMPTY, |c| c.hash_slow());
            db.insert_account_info(
                address,
                AccountInfo::new(account.balance, account.nonce.unwrap_or_default(), code_hash, code),
            );
            for (slot, value) in account.storage.iter().flatten() {
                db.insert_account_storage(address, &U256::from_be_bytes(slot.0), &U256::from_be_bytes(value.0));
            }
        }
        let config = crate::config::ArbEvmConfig::new(crate::executor::ArbBlockExecutorFactory::new(
            crate::genesis::DEV_CHAIN_ID,
        ));
        let call = |as_eth_call: bool| {
            let mut env = config.evm_env(header.header()).unwrap();
            if as_eth_call {
                env.version_mut().features.remove(
                    EvmFeatures::BLOCK_GAS_LIMIT_CHECK
                        | EvmFeatures::EIP3607
                        | EvmFeatures::BASE_FEE_CHECK
                        | EvmFeatures::FEE_CHARGE
                        | EvmFeatures::BALANCE_CHECK
                        | EvmFeatures::BALANCE_TOP_UP
                        | EvmFeatures::NONCE_CHECK,
                );
            }
            let input = crate::evm::precompiles::contracts::ArbSys::arbChainIDCall {}.abi_encode();
            let tx = TxLegacy {
                to: TxKind::Call(crate::precompiles::ARB_SYS),
                input: input.into(),
                gas_limit: 30_000_000,
                ..Default::default()
            };
            let tx: EthereumTxEnvelope<TxEip4844> =
                EthereumTxEnvelope::Legacy(Signed::new_unhashed(tx, Signature::new(U256::ZERO, U256::ZERO, false)));
            let tx = config.tx_env(alloy_consensus::transaction::Recovered::new_unchecked(tx, Address::ZERO));
            config.evm_with_env(db.clone(), env).transact_result(&tx).map(|r| (r.is_success(), r.output))
        };
        let refused = call(false).map(drop).unwrap_err().to_string();
        assert!(refused.contains("less than block base fee"), "{refused}");
        let (success, output) = call(true).unwrap();
        assert!(success);
        assert_eq!(U256::from_be_slice(&output), U256::from(crate::genesis::DEV_CHAIN_ID));
    }

    #[test]
    fn take_funds_takes_what_the_pool_has() {
        let mut pool = U256::from(10);
        assert_eq!(take_funds(&mut pool, U256::from(4)), U256::from(4));
        assert_eq!(pool, U256::from(6));
        assert_eq!(take_funds(&mut pool, U256::from(9)), U256::from(6));
        assert_eq!(pool, U256::ZERO);
    }

    #[test]
    fn intrinsic_gas_is_istanbuls_with_berlins_access_lists() {
        assert_eq!(intrinsic_gas(&[], None, 0, false, false).unwrap(), 21_000);
        assert_eq!(intrinsic_gas(&[0, 1, 0, 2], None, 0, true, false).unwrap(), 53_000 + 2 * 4 + 2 * 16);
        // Shanghai: 2 gas a word of initcode.
        assert_eq!(intrinsic_gas(&[1; 33], None, 0, true, true).unwrap(), 53_000 + 33 * 16 + 2 * 2);
        let list = AccessList(vec![alloy_eips::eip2930::AccessListItem {
            address: Address::ZERO,
            storage_keys: vec![B256::ZERO, B256::ZERO],
        }]);
        assert_eq!(intrinsic_gas(&[], Some(&list), 0, false, false).unwrap(), 21_000 + 2_400 + 2 * 1_900);
    }
}

#[cfg(test)]
mod floor_tests {
    use super::*;

    /// EIP-7623: 21,000 and 10 a token, a non-zero byte four tokens.
    #[test]
    fn the_calldata_floor_counts_tokens() {
        assert_eq!(floor_data_gas(&[]).unwrap(), 21_000);
        assert_eq!(floor_data_gas(&[0, 0, 1]).unwrap(), 21_000 + 10 * (2 + 4));
    }
}
