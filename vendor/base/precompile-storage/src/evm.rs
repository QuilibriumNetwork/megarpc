//! Production EVM-backed [`PrecompileStorageProvider`].
//!
//! [`EvmPrecompileStorageProvider`] wraps a [`PrecompileInput`] and implements
//! [`PrecompileStorageProvider`] by delegating to the live [`EvmInternals`] journal (megarpc: evm2's,
//! through [`crate::engine`], in place of alloy-evm's over revm).
//! It is constructed inside each native precompile's `run()` function and passed to
//! [`StorageCtx::enter`] so that `#[contract]`-generated storage types read/write real EVM state.

use alloy_primitives::{Address, B256, Log, LogData, U256, keccak256};
use evm2::bytecode::Bytecode;

use crate::{
    engine::{EvmInternals, PrecompileInput},
    error::{BasePrecompileError, Result},
    gas::{Gas, GasParams, JournalCheckpoint, KECCAK256, KECCAK256WORD, LOG},
    neutral::AccountInfo,
    provider::{PrecompileStorageProvider, StorageFeatures, validate_loaded_code_presence},
};

/// Production [`PrecompileStorageProvider`] backed by a live EVM journal.
///
/// Constructed from a [`PrecompileInput`] inside each native precompile's `run()` function.
/// Pass `&mut self` to [`StorageCtx::enter`] to give `#[contract]` storage types access to
/// the real EVM journal.
#[derive(Debug)]
pub struct EvmPrecompileStorageProvider<'a> {
    internals: EvmInternals<'a>,
    caller: Address,
    call_value: U256,
    gas: Gas,
    gas_params: GasParams,
    is_static: bool,
    block_number: u64,
    timestamp: U256,
    chain_id: u64,
    beneficiary: Address,
    origin: Address,
    state_gas_used: u64,
    storage_features: StorageFeatures,
}

impl<'a> EvmPrecompileStorageProvider<'a> {
    /// Consume a [`PrecompileInput`] and build the provider.
    ///
    /// `gas_params` drives all EIP-2929/2200/3529 cost calculations.
    /// Pass [`GasParams::default`] when the active spec is unknown at call site.
    pub fn new(input: PrecompileInput<'a>, gas_params: GasParams) -> Self {
        Self::new_with_storage_features(input, gas_params, StorageFeatures::Legacy)
    }

    /// Consume a [`PrecompileInput`] and build the provider with fork-specific storage features.
    pub fn new_with_storage_features(
        input: PrecompileInput<'a>,
        gas_params: GasParams,
        storage_features: StorageFeatures,
    ) -> Self {
        let PrecompileInput { gas, caller, value, is_static, internals, .. } = input;

        let mut internals = internals;
        let block_number = internals.block_number();
        let timestamp = internals.block_timestamp();
        let chain_id = internals.chain_id();
        let beneficiary = internals.block_beneficiary();
        let origin = internals.tx_origin();

        Self {
            internals,
            caller,
            call_value: value,
            gas: Gas::new(gas),
            gas_params,
            is_static,
            block_number,
            timestamp,
            chain_id,
            beneficiary,
            origin,
            state_gas_used: 0,
            storage_features,
        }
    }
}

impl PrecompileStorageProvider for EvmPrecompileStorageProvider<'_> {
    fn chain_id(&self) -> u64 {
        self.chain_id
    }

    fn timestamp(&self) -> U256 {
        self.timestamp
    }

    fn beneficiary(&self) -> Address {
        self.beneficiary
    }

    fn block_number(&self) -> u64 {
        self.block_number
    }

    fn origin(&self) -> Address {
        self.origin
    }

    fn set_code(&mut self, address: Address, code: Bytecode) -> Result<()> {
        if self.is_static {
            return Err(BasePrecompileError::StaticCallViolation);
        }

        let code_len = code.len();

        // Yellow Paper G_codedeposit: 200 gas per byte of deployed bytecode.
        self.deduct_gas(self.gas_params.code_deposit_cost(code_len))?;

        // Charge CREATE equivalent costs whenever code is written to an account that had no code,
        // regardless of its balance. A prefunded account (balance > 0, no code) passes the
        // factory's collision check (which only rejects accounts that already have code), but
        // must still pay G_create and the keccak hash cost.
        let is_new_code = {
            let state_load =
                self.internals.load_account(address).map_err(BasePrecompileError::Fatal)?;
            state_load.data.is_empty_code_hash()
        };

        if is_new_code {
            // Yellow Paper G_create: base cost for creating a new contract account.
            self.deduct_gas(self.gas_params.create_cost())?;
            // Yellow Paper G_sha3 + G_sha3word: cost of computing the stored code hash.
            let num_words = code_len.div_ceil(32) as u64;
            self.deduct_gas(KECCAK256.saturating_add(KECCAK256WORD.saturating_mul(num_words)))?;
        }

        self.internals.set_code(address, code).map_err(BasePrecompileError::Fatal)
    }

    fn with_account_info(
        &mut self,
        address: Address,
        f: &mut dyn FnMut(&AccountInfo),
    ) -> Result<()> {
        // Extract is_cold and clone AccountInfo before releasing the internals borrow.
        // load_account is sufficient: every caller only needs code_hash — never info.code.
        // code_hash is always eagerly populated; load_account_code would fetch bytecode from
        // the database unnecessarily.
        let (info, is_cold) = {
            let state_load =
                self.internals.load_account(address).map_err(BasePrecompileError::Fatal)?;
            (state_load.data, state_load.is_cold)
        };

        // EIP-2929: warm base cost always charged (100)
        self.deduct_gas(self.gas_params.warm_storage_read_cost())?;
        // dynamic cold penalty — total 2600 for a cold account access
        if is_cold {
            self.deduct_gas(self.gas_params.cold_account_additional_cost())?;
        }

        f(&info);
        Ok(())
    }

    fn with_account_code(&mut self, address: Address, f: &mut dyn FnMut(&Bytecode)) -> Result<()> {
        // Load and clone the full bytecode before releasing the journal borrow.
        let (code, is_cold) = {
            let state_load =
                self.internals.load_account_code(address).map_err(BasePrecompileError::Fatal)?;
            let (expected_hash, code) = state_load.data;
            validate_loaded_code_presence(expected_hash, &code)?;
            (code, state_load.is_cold)
        };

        // EIP-2929: charge the same account-access cost as `with_account_info`.
        self.deduct_gas(self.gas_params.warm_storage_read_cost())?;
        if is_cold {
            self.deduct_gas(self.gas_params.cold_account_additional_cost())?;
        }

        f(&code);
        Ok(())
    }

    fn sload(&mut self, address: Address, key: U256) -> Result<U256> {
        let checkpoint = self.internals.checkpoint();
        let result = (|| {
            let s = self.internals.sload(address, key).map_err(BasePrecompileError::Fatal)?;

            // EIP-2929: warm base cost always charged
            self.deduct_gas(self.gas_params.warm_storage_read_cost())?;
            // dynamic cold penalty
            if s.is_cold {
                self.deduct_gas(self.gas_params.cold_storage_additional_cost())?;
            }

            Ok(s.data)
        })();

        if result.is_ok() {
            self.internals.checkpoint_commit();
        } else {
            self.internals.checkpoint_revert(checkpoint);
        }

        result
    }

    fn tload(&mut self, address: Address, key: U256) -> Result<U256> {
        self.deduct_gas(self.gas_params.warm_storage_read_cost())?;
        Ok(self.internals.tload(address, key))
    }

    fn tload_unmetered(&mut self, address: Address, key: U256) -> Result<U256> {
        Ok(self.internals.tload(address, key))
    }

    fn sstore(&mut self, address: Address, key: U256, value: U256) -> Result<()> {
        if self.is_static {
            return Err(BasePrecompileError::StaticCallViolation);
        }
        // EIP-2200: if remaining gas is at or below the call stipend (2300), halt with
        // out-of-gas. This is the reentrancy sentry that Solidity's `.transfer()` relies on:
        // forwarding only 2300 gas guarantees the recipient cannot perform state-changing
        // SSTOREs. Without this guard, a warm-dirty rewrite (~200 gas) would succeed where
        // the EVM SSTORE opcode would have halted, breaking the 2300-gas invariant.
        if self.gas.remaining() <= self.gas_params.call_stipend() {
            return Err(BasePrecompileError::OutOfGas);
        }
        let checkpoint = self.internals.checkpoint();
        let result = (|| {
            let s =
                self.internals.sstore(address, key, value).map_err(BasePrecompileError::Fatal)?;

            // EIP-2929: static warm base cost
            self.deduct_gas(self.gas_params.sstore_static_gas())?;
            // EIP-2929 + EIP-2200: dynamic cost (cold penalty + net-metering)
            self.deduct_gas(self.gas_params.sstore_dynamic_gas(true, &s.data, s.is_cold))?;
            // EIP-3529: net-metering refund
            self.refund_gas(self.gas_params.sstore_refund(true, &s.data));

            Ok(())
        })();

        if result.is_ok() {
            self.internals.checkpoint_commit();
        } else {
            self.internals.checkpoint_revert(checkpoint);
        }

        result
    }

    fn tstore(&mut self, address: Address, key: U256, value: U256) -> Result<()> {
        if self.is_static {
            return Err(BasePrecompileError::StaticCallViolation);
        }
        self.deduct_gas(self.gas_params.warm_storage_read_cost())?;
        self.internals.tstore(address, key, value);
        Ok(())
    }

    fn emit_event(&mut self, address: Address, event: LogData) -> Result<()> {
        if self.is_static {
            return Err(BasePrecompileError::StaticCallViolation);
        }
        let cost =
            LOG + self.gas_params.log_cost(event.topics().len() as u8, event.data.len() as u64);
        self.deduct_gas(cost)?;
        self.internals.log(Log { address, data: event });
        Ok(())
    }

    fn deduct_gas(&mut self, gas: u64) -> Result<()> {
        if !self.gas.record_regular_cost(gas) {
            return Err(BasePrecompileError::OutOfGas);
        }
        Ok(())
    }

    fn deduct_state_gas(&mut self, gas: u64) -> Result<()> {
        // No separate reservoir in the precompile context; state gas is drawn from regular gas.
        self.deduct_gas(gas)?;
        self.state_gas_used = self.state_gas_used.saturating_add(gas);
        Ok(())
    }

    fn refund_gas(&mut self, gas: i64) {
        self.gas.record_refund(gas);
    }

    fn gas_limit(&self) -> u64 {
        self.gas.limit()
    }

    fn gas_used(&self) -> u64 {
        self.gas.total_gas_spent()
    }

    fn state_gas_used(&self) -> u64 {
        self.state_gas_used
    }

    fn gas_refunded(&self) -> i64 {
        self.gas.refunded()
    }

    fn reservoir(&self) -> u64 {
        0
    }

    fn storage_features(&self) -> StorageFeatures {
        self.storage_features
    }

    fn is_static(&self) -> bool {
        self.is_static
    }

    fn call_value(&self) -> U256 {
        self.call_value
    }

    fn caller(&self) -> Address {
        self.caller
    }

    fn replace_caller(&mut self, caller: Address) -> Address {
        core::mem::replace(&mut self.caller, caller)
    }

    fn checkpoint(&mut self) -> JournalCheckpoint {
        self.internals.checkpoint()
    }

    fn commit_latest_checkpoint(&mut self) {
        self.internals.checkpoint_commit();
    }

    fn checkpoint_revert(&mut self, checkpoint: JournalCheckpoint) {
        self.internals.checkpoint_revert(checkpoint);
    }

    fn metered_keccak256(&mut self, data: &[u8]) -> Result<B256> {
        let num_words =
            u64::try_from(data.len().div_ceil(32)).map_err(|_| BasePrecompileError::OutOfGas)?;
        let price = KECCAK256WORD
            .checked_mul(num_words)
            .and_then(|w| w.checked_add(KECCAK256))
            .ok_or(BasePrecompileError::OutOfGas)?;
        self.deduct_gas(price)?;
        Ok(keccak256(data))
    }
}


#[cfg(test)]
mod tests {
    //! Upstream's tests, on an evm2 EVM in place of revm's `EthEvmContext`.

    use alloy_primitives::{Address, Bytes, U256};
    use evm2::{
        BaseEvmTypes, Evm, Precompiles, SpecId, bytecode::Bytecode, env::BlockEnvExt,
        evm::InMemoryDB, registry::TxRegistry,
    };

    use crate::{
        BytesLikeHandler, Handler, StorageCtx,
        engine::{EvmInternals, PrecompileInput},
        error::BasePrecompileError,
        gas::GasParams,
        hashmap::HashMapStorageProvider,
        provider::{PrecompileStorageProvider, StorageFeatures},
    };

    type TestEvm = Evm<'static, BaseEvmTypes>;

    fn evm(spec: SpecId) -> TestEvm {
        Evm::new(spec, BlockEnvExt::default(), TxRegistry::new(), InMemoryDB::default(), Precompiles::base(spec))
    }

    fn amsterdam_provider() -> HashMapStorageProvider {
        let mut provider = HashMapStorageProvider::new(1);
        provider.set_gas_params(GasParams::new_spec(SpecId::AMSTERDAM));
        provider
    }

    fn make_evm_provider_at<'a>(
        evm: &'a mut TestEvm,
        gas_params: GasParams,
        gas: u64,
        is_static: bool,
        target: Address,
        storage_features: StorageFeatures,
    ) -> super::EvmPrecompileStorageProvider<'a> {
        let input = PrecompileInput {
            data: &[],
            gas,
            reservoir: 0,
            caller: Address::ZERO,
            value: U256::ZERO,
            target_address: target,
            is_static,
            bytecode_address: target,
            internals: EvmInternals::new(evm),
        };
        super::EvmPrecompileStorageProvider::new_with_storage_features(input, gas_params, storage_features)
    }

    fn make_evm_provider<'a>(
        evm: &'a mut TestEvm,
        gas_params: GasParams,
        gas: u64,
        is_static: bool,
    ) -> super::EvmPrecompileStorageProvider<'a> {
        make_evm_provider_at(evm, gas_params, gas, is_static, Address::ZERO, StorageFeatures::Legacy)
    }

    /// EIP-2200 stipend boundary: `remaining == call_stipend` (2300) must block.
    #[test]
    fn sstore_oog_at_call_stipend_boundary() {
        let gas_params = GasParams::default();
        let mut evm = evm(SpecId::AMSTERDAM);
        let mut provider = make_evm_provider(&mut evm, gas_params.clone(), gas_params.call_stipend(), false);

        assert_eq!(
            provider.sstore(Address::ZERO, U256::ZERO, U256::from(1u64)),
            Err(BasePrecompileError::OutOfGas),
        );
    }

    /// Below the stipend (2299): also blocked.
    #[test]
    fn sstore_oog_below_call_stipend() {
        let gas_params = GasParams::default();
        let mut evm = evm(SpecId::AMSTERDAM);
        let mut provider = make_evm_provider(&mut evm, gas_params.clone(), gas_params.call_stipend() - 1, false);

        assert_eq!(
            provider.sstore(Address::ZERO, U256::ZERO, U256::from(1u64)),
            Err(BasePrecompileError::OutOfGas),
        );
    }

    /// Strictly above the stipend: guard passes, sstore completes.
    #[test]
    fn sstore_allowed_above_call_stipend() {
        let gas_params = GasParams::default();
        let mut evm = evm(SpecId::AMSTERDAM);
        let gas = gas_params.call_stipend() + 1_000_000;
        let mut provider = make_evm_provider(&mut evm, gas_params, gas, false);

        assert!(provider.sstore(Address::ZERO, U256::ZERO, U256::from(1u64)).is_ok());
    }

    #[test]
    fn cobalt_bytes_shrink_records_revm_storage_refund() {
        let mut evm = evm(SpecId::OSAKA);
        let address = Address::repeat_byte(0x42);
        let base_slot = U256::from(10u64);
        let mut provider = make_evm_provider_at(
            &mut evm,
            GasParams::new_spec(SpecId::OSAKA),
            1_000_000,
            false,
            Address::ZERO,
            StorageFeatures::Cobalt,
        );

        StorageCtx::enter(&mut provider, |storage| {
            let mut slot = BytesLikeHandler::<Bytes>::new(base_slot, address, storage);
            slot.write(Bytes::from(vec![0x11; 64])).unwrap();
            assert_eq!(storage.gas_refunded(), 0);

            slot.write(Bytes::from_static(b"short")).unwrap();
            assert!(storage.gas_refunded() > 0, "clearing long-data slots must record a refund");
        });
    }

    /// Static-call violation is checked before the stipend guard.
    #[test]
    fn sstore_static_violation_checked_before_stipend_guard() {
        let gas_params = GasParams::default();
        let mut evm = evm(SpecId::AMSTERDAM);
        let mut provider = make_evm_provider(&mut evm, gas_params.clone(), gas_params.call_stipend(), true);

        assert_eq!(
            provider.sstore(Address::ZERO, U256::ZERO, U256::from(1u64)),
            Err(BasePrecompileError::StaticCallViolation),
        );
    }

    #[test]
    fn unmetered_tload_does_not_expose_opcode_gas() {
        let gas_params = GasParams::new_spec(SpecId::AMSTERDAM);
        let warm_read_cost = gas_params.warm_storage_read_cost();
        let mut evm = evm(SpecId::AMSTERDAM);
        let mut provider = make_evm_provider(&mut evm, gas_params, 1_000_000, false);

        assert_eq!(provider.tload_unmetered(Address::ZERO, U256::ZERO).unwrap(), U256::ZERO);
        assert_eq!(provider.gas_used(), 0);

        assert_eq!(provider.tload(Address::ZERO, U256::ZERO).unwrap(), U256::ZERO);
        assert_eq!(provider.gas_used(), warm_read_cost);
    }

    #[test]
    fn sstore_oog_reverts_local_journal_mutation() {
        let gas_params = GasParams::new_spec(SpecId::AMSTERDAM);
        let mut evm = evm(SpecId::AMSTERDAM);
        let address = Address::repeat_byte(0x42);
        let key = U256::from(7);
        let value = U256::from(99);

        {
            let gas =
                gas_params.call_stipend().saturating_add(gas_params.sstore_static_gas()).saturating_add(1);
            let mut provider =
                make_evm_provider_at(&mut evm, gas_params.clone(), gas, false, address, StorageFeatures::Legacy);
            let err = provider.sstore(address, key, value).unwrap_err();
            assert_eq!(err, BasePrecompileError::OutOfGas);
        }

        {
            let mut provider =
                make_evm_provider_at(&mut evm, gas_params.clone(), u64::MAX, false, address, StorageFeatures::Legacy);
            assert_eq!(provider.sload(address, key).unwrap(), U256::ZERO);
            assert_eq!(
                provider.gas_used(),
                gas_params.warm_storage_read_cost().saturating_add(gas_params.cold_storage_additional_cost())
            );
        }
    }

    /// An OOG `sload` must not leave the slot warmed in the journal.
    #[test]
    fn sload_oog_does_not_warm_slot() {
        let gas_params = GasParams::new_spec(SpecId::AMSTERDAM);
        let address = Address::repeat_byte(0x77);
        let key = U256::from(5);
        let mut evm = evm(SpecId::AMSTERDAM);

        {
            let gas = gas_params.warm_storage_read_cost() - 1;
            let mut provider =
                make_evm_provider_at(&mut evm, gas_params.clone(), gas, false, address, StorageFeatures::Legacy);
            assert_eq!(provider.sload(address, key), Err(BasePrecompileError::OutOfGas));
        }

        {
            let mut provider =
                make_evm_provider_at(&mut evm, gas_params.clone(), u64::MAX, false, address, StorageFeatures::Legacy);
            assert_eq!(provider.sload(address, key).unwrap(), U256::ZERO);
            assert_eq!(
                provider.gas_used(),
                gas_params.warm_storage_read_cost().saturating_add(gas_params.cold_storage_additional_cost()),
                "slot must still be cold after a failed OOG read"
            );
        }
    }

    /// `set_code` in a static context returns `StaticCallViolation` before any gas is charged.
    #[test]
    fn set_code_static_violation_before_gas_charge() {
        let gas_params = GasParams::default();
        let mut evm = evm(SpecId::AMSTERDAM);
        let mut provider = make_evm_provider(&mut evm, gas_params, 1_000_000, true);

        assert_eq!(
            provider.set_code(Address::ZERO, Bytecode::new_raw([0x60u8, 0x00].as_ref().into())),
            Err(BasePrecompileError::StaticCallViolation),
        );
        assert_eq!(provider.gas_used(), 0);
    }

    /// megarpc: through evm2's journal, writing code where none was owes the creation costs, an
    /// account with code doesn't, and the code lands.
    #[test]
    fn set_code_charges_creation_once_through_evm2() {
        let gas_params = GasParams::default();
        let mut evm = evm(SpecId::OSAKA);
        let addr = Address::repeat_byte(0x43);
        let code = Bytecode::new_raw([0x60u8, 0x00].as_ref().into());
        let hash = code.hash_slow();
        let deposit = gas_params.code_deposit_cost(2);
        let first = {
            let mut provider = make_evm_provider(&mut evm, gas_params.clone(), 1_000_000, false);
            provider.set_code(addr, code.clone()).unwrap();
            provider.gas_used()
        };
        // cold account read is not charged by set_code itself
        assert_eq!(first, deposit + gas_params.create_cost() + super::KECCAK256 + super::KECCAK256WORD);
        let second = {
            let mut provider = make_evm_provider(&mut evm, gas_params.clone(), 1_000_000, false);
            provider.set_code(addr, code).unwrap();
            provider.gas_used()
        };
        assert_eq!(second, deposit);
        assert_eq!(evm.state_mut().account_info_untracked(&addr).unwrap().map(|i| i.code_hash), Some(hash));
    }

    /// `set_code` on a prefunded account (balance > 0, no code) must charge the same gas
    /// as a fully empty account.
    #[test]
    fn set_code_prefunded_account_charges_same_gas_as_empty_account() {
        let addr = Address::from([0x43u8; 20]);
        let code = Bytecode::new_raw([0x60u8, 0x00].as_ref().into());

        let mut empty_provider = amsterdam_provider();
        empty_provider.set_code(addr, code.clone()).unwrap();
        let gas_for_empty = empty_provider.gas_deducted();

        let mut prefunded_provider = amsterdam_provider();
        prefunded_provider.set_balance(addr, U256::from(1u64));
        prefunded_provider.set_code(addr, code).unwrap();
        let gas_for_prefunded = prefunded_provider.gas_deducted();

        assert!(gas_for_empty > 0, "set_code must charge non-zero gas");
        assert_eq!(gas_for_empty, gas_for_prefunded, "prefunded account must pay identical gas to an empty account");
    }

    /// `set_code` on an account that already has code must replace it without error.
    #[test]
    fn set_code_existing_account_replaces_code() {
        let mut provider = amsterdam_provider();
        let addr = Address::from([0x42u8; 20]);
        let code1 = Bytecode::new_raw([0x60u8, 0x00].as_ref().into());
        let code2 = Bytecode::new_raw([0x60u8, 0x01].as_ref().into());
        let expected_hash = code2.hash_slow();

        provider.set_code(addr, code1).unwrap();
        provider.set_code(addr, code2).unwrap();

        assert_eq!(
            provider.get_account_info(addr).map(|i| i.code_hash),
            Some(expected_hash),
            "second set_code must replace the stored code hash"
        );
    }

    #[test]
    fn set_code_static_context_reverts_before_code_mutation() {
        let mut provider = amsterdam_provider();
        provider.set_static(true);
        let addr = Address::from([0x42u8; 20]);
        let code = Bytecode::new_raw([0x60u8, 0x00].as_ref().into());

        let err = provider.set_code(addr, code).unwrap_err();

        assert_eq!(err, BasePrecompileError::StaticCallViolation);
        assert!(provider.get_account_info(addr).is_none());
    }
}
