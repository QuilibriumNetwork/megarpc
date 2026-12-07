//! Calls into Celo's core contracts from inside a transaction, and the per-block fee-currency
//! context they fill (celo-revm's `contracts/core_contracts.rs`, `contracts/erc20.rs` and
//! `fee_currency_context.rs`, celo-kona `main`, MIT), on evm2.
//!
//! A call is a top-level message on the transaction's own state, as celo-revm's revm system
//! sub-transaction is: no intrinsic gas, no nonce or balance checks, the target warmed as a call
//! frame warms it. What it touches stays warm for the rest of the transaction and its logs stay in
//! the transaction's log list, unless it runs read-only: then it is rolled back, warmth and logs
//! with it. Its gas is its raw spend (before refunds), which Celo meters against the currency's
//! intrinsic gas.

use std::collections::HashMap;

use alloy_primitives::{Address, B256, Bytes, U256, address};
use alloy_sol_types::{SolCall, SolType, sol, sol_data};
use evm2::interpreter::{Host, MessageExt, MessageKind};
use evm2::registry::HandlerError;
use op_revm::OpEvm;

use crate::evm::celo_state;

/// celo-revm's system address for its gas-limited fee calls (`CELO_SYSTEM_ADDRESS`).
pub const CELO_SYSTEM_ADDRESS: Address = Address::ZERO;
/// revm's system address, celo-revm's caller for the directory reads.
pub const SYSTEM_ADDRESS: Address = address!("0xfffffffffffffffffffffffffffffffffffffffe");
/// revm's system-call gas limit, the directory reads'.
const SYSTEM_CALL_GAS_LIMIT: u64 = 30_000_000;

sol! {
    struct CurrencyConfig {
        address oracle;
        uint256 intrinsicGas;
    }
    function getCurrencies() external view returns (address[] memory currencies);
    function getExchangeRate(address token) view returns(uint256 numerator, uint256 denominator);
    function getCurrencyConfig(address token) public view returns (CurrencyConfig memory);

    interface IFeeCurrencyERC20 {
        function balanceOf(address account) external view returns (uint256);
        function debitGasFees(address from, uint256 value) external;
        function creditGasFees(
            address from,
            address feeRecipient,
            address gatewayFeeRecipient,
            address communityFund,
            uint256 refund,
            uint256 tipTxFee,
            uint256 gatewayFee,
            uint256 baseTxFee
        ) external;
    }
}

/// A core-contract call that didn't succeed (celo-revm's `CoreContractError`).
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The contract reverted, halted, or answered what doesn't decode: a contract failure.
    #[error("core contract execution failed: {0}")]
    Failed(String),
    /// A database or EVM failure, which aborts the block.
    #[error(transparent)]
    Fatal(#[from] HandlerError),
}

/// A call's output and raw gas spent.
pub struct CallOutcome {
    pub output: Bytes,
    pub gas_spent: u64,
}

/// Runs `input` against `target` from `caller` with `gas_limit`, keeping what it does.
pub fn call(
    host: &mut OpEvm<'_>,
    caller: Address,
    target: Address,
    input: Bytes,
    gas_limit: u64,
) -> Result<CallOutcome, CallError> {
    let code = {
        let mut account = host.state_mut().account(&target).map_err(HandlerError::from)?;
        // (as revm's call frame loads its target)
        account.warm();
        account.load_code().map_err(HandlerError::from)?
    };
    let mut message = MessageExt {
        kind: MessageKind::Call,
        depth: host.initial_call_depth(),
        gas_limit,
        destination: target,
        call_target: target,
        caller,
        input: input.into(),
        value: U256::ZERO,
        code,
        code_address: target,
        caller_is_static: false,
        salt: B256::ZERO,
        ..MessageExt::default()
    };
    let result = Host::execute_message(host, &mut message).map_err(HandlerError::from)?;
    let gas_spent = gas_limit.saturating_sub(result.gas.remaining());
    if result.stop.is_success() {
        return Ok(CallOutcome { output: result.output, gas_spent });
    }
    if result.stop.is_revert() {
        return Err(CallError::Failed(format!("revert: {}", revert_message(&result.output))));
    }
    Err(CallError::Failed(format!("halt: {:?}", result.stop)))
}

/// [`call`], rolled back: nothing it does (state, warmth, logs) survives.
pub fn call_read_only(
    host: &mut OpEvm<'_>,
    caller: Address,
    target: Address,
    input: Bytes,
    gas_limit: u64,
) -> Result<CallOutcome, CallError> {
    let checkpoint = host.state().checkpoint();
    let result = call(host, caller, target, input, gas_limit);
    let features = host.version().features;
    host.state_mut().rollback(checkpoint, features);
    result
}

/// The `Error(string)` selector.
const ERROR_STRING_SELECTOR: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];

/// celo-revm's `get_revert_message`.
fn revert_message(output: &Bytes) -> String {
    if output.len() >= 4 && output.starts_with(&ERROR_STRING_SELECTOR) {
        match <sol_data::String as SolType>::abi_decode(&output[4..]) {
            Ok(message) => message,
            Err(e) => format!("could not decode: {output:?}, {e:?}"),
        }
    } else {
        format!("no revert message: {output:?}")
    }
}

/// A registered fee currency: its exchange rate (native to currency, numerator over denominator)
/// and the intrinsic gas it adds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeeCurrencyInfo {
    pub exchange_rate: (U256, U256),
    pub intrinsic_gas: u64,
}

/// An unregistered fee currency (celo-revm's `FeeCurrencyError`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("fee currency not registered: {0}")]
pub struct NotRegistered(pub Address);

/// The fee currencies as a block's first state has them (celo-revm's `FeeCurrencyContext`).
#[derive(Clone, Debug, Default)]
pub struct FeeCurrencyContext {
    currencies: HashMap<Address, FeeCurrencyInfo>,
    pub updated_at_block: Option<U256>,
}

impl FeeCurrencyContext {
    pub fn new(currencies: HashMap<Address, FeeCurrencyInfo>, updated_at_block: Option<U256>) -> Self {
        Self { currencies, updated_at_block }
    }

    fn registered(&self, currency: Address) -> Result<&FeeCurrencyInfo, NotRegistered> {
        self.currencies.get(&currency).ok_or(NotRegistered(currency))
    }

    pub fn currency_intrinsic_gas_cost(&self, currency: Option<Address>) -> Result<u64, NotRegistered> {
        let Some(currency) = currency else { return Ok(0) };
        Ok(self.registered(currency)?.intrinsic_gas)
    }

    /// The debit and credit together may spend three times the intrinsic gas.
    pub fn max_allowed_currency_intrinsic_gas_cost(&self, currency: Address) -> Result<u64, NotRegistered> {
        self.currency_intrinsic_gas_cost(Some(currency)).map(|cost| cost.saturating_mul(3))
    }

    pub fn currency_exchange_rate(&self, currency: Option<Address>) -> Result<(U256, U256), NotRegistered> {
        let Some(currency) = currency else { return Ok((U256::ONE, U256::ONE)) };
        Ok(self.registered(currency)?.exchange_rate)
    }

    /// A native amount in `currency` (native passes through).
    pub fn celo_to_currency(&self, currency: Option<Address>, amount: U256) -> Result<U256, NotRegistered> {
        let Some(currency) = currency else { return Ok(amount) };
        let (numerator, denominator) = self.registered(currency)?.exchange_rate;
        Ok(amount.saturating_mul(numerator) / denominator)
    }

    /// A `currency` amount in native CELO (native passes through).
    pub fn currency_to_celo(&self, currency: Option<Address>, amount: U256) -> Result<U256, NotRegistered> {
        let Some(currency) = currency else { return Ok(amount) };
        let (numerator, denominator) = self.registered(currency)?.exchange_rate;
        Ok(amount.saturating_mul(denominator) / numerator)
    }
}

/// Reads the fee currencies from the FeeCurrencyDirectory (celo-revm's `get_currency_info`):
/// a currency whose rate or config can't be read is dropped. Fatal errors propagate.
pub fn load_currencies(
    host: &mut OpEvm<'_>,
    directory: Address,
) -> Result<HashMap<Address, FeeCurrencyInfo>, HandlerError> {
    let read = |host: &mut OpEvm<'_>, input: Vec<u8>| -> Result<Option<Bytes>, HandlerError> {
        match call_read_only(host, SYSTEM_ADDRESS, directory, input.into(), SYSTEM_CALL_GAS_LIMIT) {
            Ok(outcome) => Ok(Some(outcome.output)),
            Err(CallError::Failed(e)) => {
                tracing::debug!(target: "celo", %directory, error = e, "fee currency directory read failed");
                Ok(None)
            }
            Err(CallError::Fatal(e)) => Err(e),
        }
    };
    let Some(output) = read(host, getCurrenciesCall {}.abi_encode())? else { return Ok(HashMap::new()) };
    if output.is_empty() {
        // (no directory: a chain without Celo's core contracts)
        return Ok(HashMap::new());
    }
    let Ok(currencies) = getCurrenciesCall::abi_decode_returns(&output) else { return Ok(HashMap::new()) };
    let mut info = HashMap::with_capacity(currencies.len());
    for token in currencies {
        let rate = read(host, getExchangeRateCall { token }.abi_encode())?
            .and_then(|output| getExchangeRateCall::abi_decode_returns(&output).ok())
            .filter(|rate| !rate.numerator.is_zero() && !rate.denominator.is_zero());
        let Some(rate) = rate else {
            tracing::warn!(target: "celo", %token, "fee currency dropped: its exchange rate can't be read");
            continue;
        };
        let config = read(host, getCurrencyConfigCall { token }.abi_encode())?
            .and_then(|output| getCurrencyConfigCall::abi_decode_returns(&output).ok());
        let Some(config) = config else {
            tracing::warn!(target: "celo", %token, "fee currency dropped: its intrinsic gas can't be read");
            continue;
        };
        let intrinsic_gas = config.intrinsicGas.try_into().unwrap_or(u64::MAX);
        info.insert(token, FeeCurrencyInfo { exchange_rate: (rate.numerator, rate.denominator), intrinsic_gas });
    }
    Ok(info)
}

/// Loads the block's fee-currency context at its first transaction (celo-revm's
/// `load_fee_currency_context`). The reads leave nothing warm for the transaction.
pub fn load_fee_currency_context(host: &mut OpEvm<'_>) -> Result<(), HandlerError> {
    let number = host.block().number;
    let Some(state) = celo_state(host) else { return Ok(()) };
    if state.fee_currencies.updated_at_block == Some(number) {
        return Ok(());
    }
    let directory = state.addresses.fee_currency_directory;
    let currencies = load_currencies(host, directory)?;
    if let Some(state) = crate::evm::celo_state_mut(host) {
        state.fee_currencies = FeeCurrencyContext::new(currencies, Some(number));
    }
    Ok(())
}

/// A currency's `balanceOf(account)`, read-only.
pub fn balance_of(host: &mut OpEvm<'_>, token: Address, account: Address) -> Result<U256, CallError> {
    let input = IFeeCurrencyERC20::balanceOfCall { account }.abi_encode().into();
    let outcome = call_read_only(host, SYSTEM_ADDRESS, token, input, SYSTEM_CALL_GAS_LIMIT)?;
    IFeeCurrencyERC20::balanceOfCall::abi_decode_returns(&outcome.output)
        .map_err(|e| CallError::Failed(format!("malformed return data: {e}")))
}

/// `debitGasFees(from, value)` within `gas_limit`; its raw gas spent.
pub fn debit_gas_fees(
    host: &mut OpEvm<'_>,
    token: Address,
    from: Address,
    value: U256,
    gas_limit: u64,
) -> Result<u64, CallError> {
    let input = IFeeCurrencyERC20::debitGasFeesCall { from, value }.abi_encode().into();
    Ok(call(host, CELO_SYSTEM_ADDRESS, token, input, gas_limit)?.gas_spent)
}

/// `creditGasFees(...)` within `gas_limit`; its raw gas spent. Its transient storage is cleared
/// after it, as a committed revm system call's is.
#[allow(clippy::too_many_arguments)]
pub fn credit_gas_fees(
    host: &mut OpEvm<'_>,
    token: Address,
    from: Address,
    fee_recipient: Address,
    community_fund: Address,
    refund: U256,
    tip_tx_fee: U256,
    base_tx_fee: U256,
    gas_limit: u64,
) -> Result<u64, CallError> {
    let input = IFeeCurrencyERC20::creditGasFeesCall {
        from,
        feeRecipient: fee_recipient,
        gatewayFeeRecipient: Address::ZERO,
        communityFund: community_fund,
        refund,
        tipTxFee: tip_tx_fee,
        gatewayFee: U256::ZERO,
        baseTxFee: base_tx_fee,
    }
    .abi_encode()
    .into();
    let spent = call(host, CELO_SYSTEM_ADDRESS, token, input, gas_limit)?.gas_spent;
    host.state_mut().clear_transient_storage();
    Ok(spent)
}
