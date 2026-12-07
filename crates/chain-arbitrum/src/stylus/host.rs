//! The host imports a program calls, on the EVM: each one's ink, the EVM gas it buys, and its
//! effects.

use std::borrow::Cow;
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use evm2::bytecode::Bytecode;
use evm2::interpreter::{Host as _, MessageExt, MessageKind, derive_create_destination};

use super::runtime::{Instance, Trap};
use crate::arbos::programs::{StylusParams, memory_charge};
use crate::evm::ArbEvmTypes;

// Base ink.
const H: u64 = 8_400;
const PTR: u64 = 5_040;
const API: u64 = 59_673;
const DIV: u64 = 20_000;
const ADD_MOD: u64 = 21_000;
const MUL_MOD: u64 = 24_100;

fn read_price(n: u64) -> u64 {
    16_381 + 55 * n.saturating_sub(32)
}

fn write_price(n: u64) -> u64 {
    5_040 + 30 * n.saturating_sub(32)
}

fn keccak_price(n: u64) -> u64 {
    121_800u64.saturating_add(21_000u64.saturating_mul(n.div_ceil(32).saturating_sub(2)))
}

fn pow_price(exponent: &[u8; 32]) -> u64 {
    let zeros = exponent.iter().take_while(|b| **b == 0).count() as u64;
    3_000 + 17_500 * (33 - zeros)
}

fn failure<T>(why: &str) -> Result<T, Trap> {
    Err(Trap::Failure(why.to_owned()))
}

fn fatal(error: impl std::fmt::Display) -> Trap {
    Trap::Fatal(error.to_string())
}

/// A storage cache entry: the value now, and the one known on chain (`None`: unknown).
#[derive(Clone, Copy, Debug)]
struct Cached {
    current: B256,
    known: Option<B256>,
}

/// What a program sees of its call, and its run's own state.
pub struct EvmImports<'e, 'h> {
    pub evm: &'e mut evm2::Evm<'h, ArbEvmTypes>,
    pub params: StylusParams,
    pub arbos: u64,
    /// The executing contract (the delegator under a delegate call).
    pub address: Address,
    pub caller: Address,
    /// The caller of this frame's caller frame, which nested frames see as their caller.
    pub frame_caller: Address,
    pub value: U256,
    pub calldata: Vec<u8>,
    pub is_static: bool,
    pub depth: u16,
    pub reentrant: bool,
    /// The output (`write_result`).
    pub outs: Vec<u8>,
    return_data: Vec<u8>,
    cache: BTreeMap<B256, Cached>,
    reads: u64,
    writes: u64,
    code_memo: Option<(Address, Bytes)>,
    /// Gas refunds to record if the run succeeds.
    pub refund: i64,
}

impl<'e, 'h> EvmImports<'e, 'h> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        evm: &'e mut evm2::Evm<'h, ArbEvmTypes>,
        params: StylusParams,
        arbos: u64,
        address: Address,
        caller: Address,
        value: U256,
        calldata: Vec<u8>,
        is_static: bool,
        depth: u16,
        reentrant: bool,
    ) -> Self {
        Self {
            evm,
            params,
            arbos,
            address,
            caller,
            frame_caller: caller,
            value,
            calldata,
            is_static,
            depth,
            reentrant,
            outs: Vec::new(),
            return_data: Vec::new(),
            cache: BTreeMap::new(),
            reads: 0,
            writes: 0,
            code_memo: None,
            refund: 0,
        }
    }

    fn price(&self) -> u64 {
        u64::from(self.params.ink_price.max(1))
    }

    fn gas_left(&self, instance: &Instance<'_>) -> u64 {
        instance.ink_left() / self.price()
    }

    fn buy_gas(&self, instance: &mut Instance<'_>, gas: u64) -> Result<(), Trap> {
        instance.buy_ink(gas.saturating_mul(self.price()))
    }

    fn require_gas(&self, instance: &mut Instance<'_>, gas: u64) -> Result<(), Trap> {
        instance.require_ink(gas.saturating_mul(self.price()))
    }

    /// Records `amount` of resource `kind` for the program's frame.
    fn record(&mut self, kind: usize, amount: u64) {
        if amount != 0 {
            self.evm.ext_mut().multigas.record(kind, amount);
        }
    }

    fn address_at(instance: &Instance<'_>, ptr: u64) -> Result<Address, Trap> {
        Ok(Address::from_slice(instance.read(ptr as u32, 20)?))
    }

    /// `storage_flush_cache`.
    fn flush(&mut self, instance: &mut Instance<'_>, clear: bool) -> Result<(), Trap> {
        instance.buy_ink(H + API)?;
        self.require_gas(instance, 2_300)?;
        let gas = self.gas_left(instance);
        let dirty: Vec<(B256, B256)> =
            self.cache.iter().filter(|(_, c)| c.known != Some(c.current)).map(|(k, c)| (*k, c.current)).collect();
        if !dirty.is_empty() {
            if self.is_static {
                return failure("a storage flush in a static context");
            }
            let mut total: u64 = 0;
            let mut refund: i64 = 0;
            let mut parts = crate::multigas::MultiGas::default();
            for (key, value) in &dirty {
                let store = self
                    .evm
                    .sstore(&self.address, &U256::from_be_bytes(key.0), &U256::from_be_bytes(value.0), false)
                    .map_err(fatal)?;
                let (original, current, new) = (store.original_value, store.present_value, store.new_value);
                let mut cost = if store.is_cold { 2_100 } else { 0 };
                parts.add(crate::multigas::STORAGE_ACCESS_READ, cost);
                let (kind, amount) = if new == current {
                    (crate::multigas::COMPUTATION, 100)
                } else if original == current {
                    if original.is_zero() {
                        (crate::multigas::STORAGE_GROWTH, 20_000)
                    } else {
                        (crate::multigas::STORAGE_ACCESS_WRITE, 2_900)
                    }
                } else {
                    (crate::multigas::COMPUTATION, 100)
                };
                parts.add(kind, amount);
                cost += amount;
                if new != current {
                    if original == current {
                        if !original.is_zero() && new.is_zero() {
                            refund += 4_800;
                        }
                    } else {
                        if !original.is_zero() {
                            if current.is_zero() {
                                refund -= 4_800;
                            } else if new.is_zero() {
                                refund += 4_800;
                            }
                        }
                        if new == original {
                            refund += if original.is_zero() { 19_900 } else { 2_800 };
                        }
                    }
                }
                total = total.saturating_add(cost);
            }
            if total > gas {
                // The frame reverts, taking the writes with it.
                return if self.arbos >= 50 {
                    instance.require_ink(u64::MAX).map(|_| ())
                } else {
                    failure("a storage flush past the gas left")
                };
            }
            if self.arbos >= 32 {
                self.buy_gas(instance, total)?;
            }
            // Recorded once the whole flush is paid for.
            for (kind, amount) in parts.0.iter().enumerate() {
                self.record(kind, *amount);
            }
            self.refund += refund;
        }
        if clear {
            self.cache.clear();
        } else {
            for entry in self.cache.values_mut() {
                entry.known = Some(entry.current);
            }
        }
        Ok(())
    }

    /// The calls: `(status, return data length)`.
    #[allow(clippy::too_many_arguments)]
    fn call(
        &mut self,
        instance: &mut Instance<'_>,
        kind: MessageKind,
        to_ptr: u64,
        data_ptr: u64,
        len: u64,
        value_ptr: Option<u64>,
        gas_arg: u64,
        ret_len_ptr: u64,
    ) -> Result<u32, Trap> {
        instance.buy_ink(H + 3 * PTR + API)?;
        instance.buy_ink(read_price(len))?;
        instance.buy_ink(read_price(len))?;
        let gas_left = self.gas_left(instance);
        let gas_req = gas_arg.min(gas_left);
        let to = Self::address_at(instance, to_ptr)?;
        let input = instance.read(data_ptr as u32, len as u32)?.to_vec();
        let value = match value_ptr {
            Some(ptr) => U256::from_be_bytes(instance.read32(ptr as u32)?),
            None => U256::ZERO,
        };
        let (status, cost, data) = 'call: {
            if kind == MessageKind::Call && self.is_static && !value.is_zero() {
                break 'call (2, 0, Vec::new());
            }
            let mut base = 100u64;
            let over = |base: u64| base > gas_left;
            if over(base) {
                break 'call (2, gas_left, Vec::new());
            }
            let account = self.evm.load_account(&to, true, false).map_err(fatal)?;
            if account.is_cold {
                base += 2_500;
                if over(base) {
                    break 'call (2, gas_left, Vec::new());
                }
            }
            if !value.is_zero() && account.is_empty {
                base += 25_000;
                if over(base) {
                    break 'call (2, gas_left, Vec::new());
                }
            }
            if !value.is_zero() {
                base += 9_000;
                if over(base) {
                    break 'call (2, gas_left, Vec::new());
                }
            }
            // The call's own charges, then its frame's record.
            self.record(crate::multigas::COMPUTATION, 100);
            self.record(crate::multigas::STORAGE_ACCESS_READ, if account.is_cold { 2_500 } else { 0 });
            if !value.is_zero() {
                self.record(crate::multigas::STORAGE_GROWTH, if account.is_empty { 25_000 } else { 0 });
                self.record(crate::multigas::COMPUTATION, 9_000);
            }
            let start = ((u128::from(gas_left - base) * 63) / 64) as u64;
            let mut gas = start.min(gas_req);
            if !value.is_zero() {
                gas += 2_300;
            }
            let (destination, caller, call_value) = match kind {
                MessageKind::DelegateCall => (self.address, self.caller, self.value),
                MessageKind::StaticCall => (to, self.address, U256::ZERO),
                _ => (to, self.address, value),
            };
            let mut message = MessageExt {
                kind,
                depth: self.depth.saturating_add(1),
                gas_limit: gas,
                reservoir: 0,
                destination,
                call_target: to,
                caller,
                input: Bytes::from(input).into(),
                value: call_value,
                code: account.code,
                code_address: to,
                caller_is_static: self.is_static,
                salt: B256::ZERO,
                ext: Default::default(),
                _non_exhaustive: (),
            };
            self.evm.push_frame_caller(self.frame_caller);
            self.evm.ext_mut().multigas.enter();
            let result = self.evm.execute_message(&mut message);
            self.evm.pop_frame_caller();
            let result = result.map_err(fatal)?;
            if result.stop.is_fatal() {
                return Err(Trap::Fatal(format!("a nested call stopped fatally: {:?}", result.stop)));
            }
            self.evm.ext_mut().multigas.leave(crate::evm::resources::child_used(gas, &result));
            let returned = result.gas.remaining();
            let ok = result.is_success();
            if ok {
                self.refund += result.gas.refunded();
            }
            let data = if ok || result.stop.is_revert() { result.output.to_vec() } else { Vec::new() };
            (if ok { 0 } else { 2 }, base + gas.saturating_sub(returned), data)
        };
        self.buy_gas(instance, cost)?;
        let len = data.len() as u32;
        self.return_data = data;
        instance.write(ret_len_ptr as u32, &len.to_le_bytes())?;
        Ok(status)
    }

    /// The creates.
    #[allow(clippy::too_many_arguments)]
    fn create(
        &mut self,
        instance: &mut Instance<'_>,
        code_ptr: u64,
        len: u64,
        endowment_ptr: u64,
        salt_ptr: Option<u64>,
        address_ptr: u64,
        revert_len_ptr: u64,
    ) -> Result<(), Trap> {
        instance.buy_ink(if salt_ptr.is_some() { H + 4 * PTR + API } else { H + 3 * PTR + API })?;
        instance.buy_ink(read_price(len))?;
        instance.buy_ink(read_price(len))?;
        let code = instance.read(code_ptr as u32, len as u32)?.to_vec();
        let endowment = U256::from_be_bytes(instance.read32(endowment_ptr as u32)?);
        let salt = match salt_ptr {
            Some(ptr) => Some(B256::from(instance.read32(ptr as u32)?)),
            None => None,
        };
        let gas = self.gas_left(instance);
        if self.is_static {
            return failure("a create in a static context");
        }
        let base = 32_000 + if salt.is_some() { 6 * len.div_ceil(32) } else { 0 };
        if gas < base {
            return failure("a create without its base gas");
        }
        let mut g = gas - base;
        g -= g / 64;
        let kind = if salt.is_some() { MessageKind::Create2 } else { MessageKind::Create };
        let nonce = self.evm.load_account(&self.address, false, false).map_err(fatal)?.nonce;
        let salt = salt.unwrap_or_default();
        let destination = derive_create_destination(kind, &self.address, &salt, &code, nonce);
        let mut message = MessageExt {
            kind,
            depth: self.depth.saturating_add(1),
            gas_limit: g,
            reservoir: 0,
            destination,
            call_target: destination,
            caller: self.address,
            code: Bytecode::new_legacy(Bytes::from(code.clone())),
            input: Bytes::from(code).into(),
            value: endowment,
            code_address: destination,
            caller_is_static: false,
            salt,
            ext: Default::default(),
            _non_exhaustive: (),
        };
        self.record(crate::multigas::COMPUTATION, base);
        self.evm.push_frame_caller(self.frame_caller);
        self.evm.ext_mut().multigas.enter();
        let result = self.evm.execute_message(&mut message);
        self.evm.pop_frame_caller();
        let result = result.map_err(fatal)?;
        if result.stop.is_fatal() {
            return Err(Trap::Fatal(format!("a nested create stopped fatally: {:?}", result.stop)));
        }
        // The deployed code's 200 gas a byte is the creation frame's storage growth.
        if result.is_success()
            && let Some(created) = result.created_address
            && self.evm.ext().multigas.is_on()
        {
            let code = self.evm.state_mut().code_untracked(&created).map_err(fatal)?;
            let deposit = (code.original_byte_slice().len() as u64).saturating_mul(200);
            self.evm.ext_mut().multigas.record(crate::multigas::STORAGE_GROWTH, deposit);
        }
        self.evm.ext_mut().multigas.leave(crate::evm::resources::child_used(g, &result));
        let ok = result.is_success();
        if ok {
            self.refund += result.gas.refunded();
        }
        let address = if ok { result.created_address.unwrap_or_default() } else { Address::ZERO };
        let data = if result.stop.is_revert() { result.output.to_vec() } else { Vec::new() };
        let cost = gas.saturating_sub(result.gas.remaining() + (gas - base) / 64);
        self.buy_gas(instance, cost)?;
        let len = data.len() as u32;
        self.return_data = data;
        instance.write(revert_len_ptr as u32, &len.to_le_bytes())?;
        instance.write(address_ptr as u32, address.as_slice())?;
        Ok(())
    }

    /// `account_code` and `account_code_size`: the code, after the charges.
    fn code_of(&mut self, instance: &mut Instance<'_>, address_ptr: u64) -> Result<Bytes, Trap> {
        instance.buy_ink(H + API)?;
        self.require_gas(instance, 2_600)?;
        let address = Self::address_at(instance, address_ptr)?;
        let gas = self.gas_left(instance);
        if let Some((memo, code)) = &self.code_memo
            && *memo == address
        {
            return Ok(code.clone());
        }
        let account = self.evm.load_account(&address, true, false).map_err(fatal)?;
        let cost = 700 + if account.is_cold { 2_600 } else { 100 };
        self.record(crate::multigas::STORAGE_ACCESS_READ, 700 + if account.is_cold { 2_500 } else { 0 });
        self.record(crate::multigas::COMPUTATION, 100);
        let code = if gas < cost { Bytes::new() } else { account.code.original_bytes() };
        if self.arbos < 40 || !code.is_empty() {
            self.code_memo = Some((address, code.clone()));
        }
        self.buy_gas(instance, cost)?;
        Ok(code)
    }

    /// `account_balance` and `account_codehash`'s access.
    fn touch(&mut self, instance: &mut Instance<'_>, address_ptr: u64) -> Result<Address, Trap> {
        instance.buy_ink(H + 2 * PTR + API)?;
        self.require_gas(instance, 2_600)?;
        let address = Self::address_at(instance, address_ptr)?;
        let cold = self.evm.load_account(&address, false, false).map_err(fatal)?.is_cold;
        self.record(crate::multigas::STORAGE_ACCESS_READ, if cold { 2_500 } else { 0 });
        self.record(crate::multigas::COMPUTATION, 100);
        self.buy_gas(instance, if cold { 2_600 } else { 100 })?;
        Ok(address)
    }
}

impl super::runtime::Imports for EvmImports<'_, '_> {
    fn call(&mut self, instance: &mut Instance<'_>, host: usize, args: &[u64]) -> Result<Vec<u64>, Trap> {
        let a = |i: usize| args[i];
        let none = Ok(Vec::new());
        match super::compile::HOST_FUNCTIONS[host].0 {
            "read_args" => {
                instance.buy_ink(H)?;
                instance.buy_ink(write_price(self.calldata.len() as u64))?;
                let data = self.calldata.clone();
                instance.write(a(0) as u32, &data)?;
                none
            }
            "write_result" => {
                instance.buy_ink(H)?;
                instance.buy_ink(read_price(a(1)))?;
                instance.buy_ink(read_price(a(1)))?;
                self.outs = instance.read(a(0) as u32, a(1) as u32)?.to_vec();
                none
            }
            "exit_early" => Err(Trap::Exit(a(0) as u32)),
            "storage_load_bytes32" => {
                instance.buy_ink(H + 2 * PTR)?;
                let api = if self.arbos < 32 { API } else { API / self.price() };
                self.require_gas(instance, 2_100 + 10 + api)?;
                let key = B256::from(instance.read32(a(0) as u32)?);
                self.reads += 1;
                let base = match self.reads {
                    0..=32 => 0,
                    33..=128 => 2,
                    _ => 10,
                };
                let (value, cost) = match self.cache.get(&key) {
                    Some(entry) => (entry.current, base),
                    None => {
                        let load = self.evm.sload(&self.address, &U256::from_be_bytes(key.0), false).map_err(fatal)?;
                        self.record(crate::multigas::STORAGE_ACCESS_READ, if load.is_cold { 2_000 } else { 0 });
                        self.record(crate::multigas::COMPUTATION, 100);
                        let value = B256::from(load.value);
                        self.cache.insert(key, Cached { current: value, known: Some(value) });
                        (value, base + if load.is_cold { 2_100 } else { 100 } + api)
                    }
                };
                self.buy_gas(instance, cost)?;
                instance.write(a(1) as u32, value.as_slice())?;
                none
            }
            "storage_cache_bytes32" => {
                instance.buy_ink(H + 2 * PTR)?;
                self.require_gas(instance, 2_310)?;
                let key = B256::from(instance.read32(a(0) as u32)?);
                let value = B256::from(instance.read32(a(1) as u32)?);
                self.writes += 1;
                let cost = match self.writes {
                    0..=8 => 0,
                    9..=64 => 7,
                    _ => 10,
                };
                self.cache
                    .entry(key)
                    .and_modify(|entry| entry.current = value)
                    .or_insert(Cached { current: value, known: None });
                self.buy_gas(instance, cost)?;
                none
            }
            "storage_flush_cache" => {
                self.flush(instance, a(0) as u32 != 0)?;
                none
            }
            "transient_load_bytes32" => {
                instance.buy_ink(H + 2 * PTR + API)?;
                self.buy_gas(instance, 100)?;
                let key = U256::from_be_bytes(instance.read32(a(0) as u32)?);
                let value = self.evm.tload(&self.address, &key);
                instance.write(a(1) as u32, &value.to_be_bytes::<32>())?;
                none
            }
            "transient_store_bytes32" => {
                instance.buy_ink(H + 2 * PTR + API)?;
                self.buy_gas(instance, 100)?;
                let key = U256::from_be_bytes(instance.read32(a(0) as u32)?);
                let value = U256::from_be_bytes(instance.read32(a(1) as u32)?);
                if self.is_static {
                    return failure("a transient store in a static context");
                }
                self.evm.tstore(&self.address, &key, &value);
                none
            }
            "call_contract" => {
                Ok(vec![u64::from(self.call(instance, MessageKind::Call, a(0), a(1), a(2), Some(a(3)), a(4), a(5))?)])
            }
            "delegate_call_contract" => Ok(vec![u64::from(self.call(
                instance,
                MessageKind::DelegateCall,
                a(0),
                a(1),
                a(2),
                None,
                a(3),
                a(4),
            )?)]),
            "static_call_contract" => {
                Ok(vec![u64::from(self.call(instance, MessageKind::StaticCall, a(0), a(1), a(2), None, a(3), a(4))?)])
            }
            "create1" => {
                self.create(instance, a(0), a(1), a(2), None, a(3), a(4))?;
                none
            }
            "create2" => {
                self.create(instance, a(0), a(1), a(2), Some(a(3)), a(4), a(5))?;
                none
            }
            "read_return_data" => {
                instance.buy_ink(H + API)?;
                let (dest, offset, size) = (a(0), a(1) as u32 as usize, a(2) as u32 as usize);
                let max = self.return_data.len().saturating_sub(offset);
                instance.buy_ink(write_price(size.min(max) as u64))?;
                if max == 0 {
                    return Ok(vec![0]);
                }
                let end = (offset.saturating_add(size)).min(self.return_data.len()).min(u32::MAX as usize);
                let bytes = self.return_data[offset..end].to_vec();
                if !bytes.is_empty() {
                    instance.write(dest as u32, &bytes)?;
                }
                Ok(vec![bytes.len() as u64])
            }
            "return_data_size" => {
                instance.buy_ink(H)?;
                Ok(vec![self.return_data.len() as u64])
            }
            "emit_log" => {
                instance.buy_ink(H + API)?;
                let (ptr, len, topics) = (a(0), a(1), a(2));
                if topics > 4 || len < 32 * topics {
                    return failure("a log with bad topics");
                }
                instance.buy_ink(read_price(len))?;
                self.record(crate::multigas::HISTORY_GROWTH, 256 * topics + 8 * (len - 32 * topics));
                self.buy_gas(instance, 375 * (1 + topics) + 8 * (len - 32 * topics))?;
                let bytes = instance.read(ptr as u32, len as u32)?.to_vec();
                if self.is_static {
                    return failure("a log in a static context");
                }
                let split = 32 * topics as usize;
                let topics: Vec<B256> = bytes[..split].chunks(32).map(B256::from_slice).collect();
                evm2::interpreter::Host::log(
                    &mut *self.evm,
                    &self.address,
                    Cow::Owned(topics),
                    Cow::Owned(bytes[split..].to_vec()),
                );
                none
            }
            "account_balance" => {
                let address = self.touch(instance, a(0))?;
                let balance = self.evm.load_account(&address, false, false).map_err(fatal)?.balance;
                instance.write(a(1) as u32, &balance.to_be_bytes::<32>())?;
                none
            }
            "account_codehash" => {
                let address = self.touch(instance, a(0))?;
                let hash = crate::arbos::Host::code_hash(&mut *self.evm, address).map_err(fatal)?;
                let hash = if hash.is_zero() && self.evm.state_mut().account(&address).map_err(fatal)?.get().is_some() {
                    alloy_primitives::KECCAK256_EMPTY
                } else {
                    hash
                };
                instance.write(a(1) as u32, hash.as_slice())?;
                none
            }
            "account_code_size" => Ok(vec![self.code_of(instance, a(0))?.len() as u64]),
            "account_code" => {
                let code = self.code_of(instance, a(0))?;
                instance.buy_ink(write_price(code.len() as u64))?;
                let (offset, size) = (a(1) as u32 as usize, a(2) as u32 as usize);
                let start = offset.min(code.len());
                let end = offset.saturating_add(size).min(code.len()).max(start);
                instance.write(a(3) as u32, &code[start..end])?;
                Ok(vec![(end - start) as u64])
            }
            "evm_gas_left" => {
                instance.buy_ink(H)?;
                Ok(vec![self.gas_left(instance)])
            }
            "evm_ink_left" => {
                instance.buy_ink(H)?;
                Ok(vec![instance.ink_left()])
            }
            "block_basefee" => {
                instance.buy_ink(H + PTR)?;
                let fee = self.evm.block().basefee;
                instance.write(a(0) as u32, &fee.to_be_bytes::<32>())?;
                none
            }
            "chainid" => {
                instance.buy_ink(H)?;
                Ok(vec![u64::try_from(self.evm.tx_env().chain_id).unwrap_or(u64::MAX)])
            }
            "block_coinbase" => {
                instance.buy_ink(H + PTR)?;
                let coinbase = self.evm.block().beneficiary;
                instance.write(a(0) as u32, coinbase.as_slice())?;
                none
            }
            "block_gas_limit" => {
                instance.buy_ink(H)?;
                Ok(vec![u64::try_from(self.evm.block().gas_limit).unwrap_or(u64::MAX)])
            }
            "block_number" => {
                instance.buy_ink(H)?;
                Ok(vec![self.evm.tx_env().ext.l1_block_number])
            }
            "block_timestamp" => {
                instance.buy_ink(H)?;
                Ok(vec![u64::try_from(self.evm.block().timestamp).unwrap_or(u64::MAX)])
            }
            "contract_address" => {
                instance.buy_ink(H + PTR)?;
                instance.write(a(0) as u32, self.address.as_slice())?;
                none
            }
            "math_div" | "math_mod" | "math_pow" => {
                let name = super::compile::HOST_FUNCTIONS[host].0;
                instance.buy_ink(if name == "math_pow" { H + 3 * PTR } else { H + 3 * PTR + DIV })?;
                let x = U256::from_be_bytes(instance.read32(a(0) as u32)?);
                let y_bytes = instance.read32(a(1) as u32)?;
                let y = U256::from_be_bytes(y_bytes);
                let result = match name {
                    "math_div" => x.checked_div(y).unwrap_or_default(),
                    "math_mod" => x.checked_rem(y).unwrap_or_default(),
                    _ => {
                        instance.buy_ink(pow_price(&y_bytes))?;
                        x.wrapping_pow(y)
                    }
                };
                instance.write(a(0) as u32, &result.to_be_bytes::<32>())?;
                none
            }
            "math_add_mod" | "math_mul_mod" => {
                let add = super::compile::HOST_FUNCTIONS[host].0 == "math_add_mod";
                instance.buy_ink(if add { H + 4 * PTR + ADD_MOD } else { H + 4 * PTR + MUL_MOD })?;
                let x = U256::from_be_bytes(instance.read32(a(0) as u32)?);
                let y = U256::from_be_bytes(instance.read32(a(1) as u32)?);
                let m = U256::from_be_bytes(instance.read32(a(2) as u32)?);
                let result = if add { x.add_mod(y, m) } else { x.mul_mod(y, m) };
                instance.write(a(0) as u32, &result.to_be_bytes::<32>())?;
                none
            }
            "msg_reentrant" => {
                instance.buy_ink(H)?;
                Ok(vec![u64::from(self.reentrant)])
            }
            "msg_sender" => {
                instance.buy_ink(H + PTR)?;
                instance.write(a(0) as u32, self.caller.as_slice())?;
                none
            }
            "msg_value" => {
                instance.buy_ink(H + PTR)?;
                instance.write(a(0) as u32, &self.value.to_be_bytes::<32>())?;
                none
            }
            "native_keccak256" => {
                instance.buy_ink(keccak_price(a(1)))?;
                let digest = keccak256(instance.read(a(0) as u32, a(1) as u32)?);
                instance.write(a(2) as u32, digest.as_slice())?;
                none
            }
            "tx_gas_price" => {
                instance.buy_ink(H + PTR)?;
                let price = self.evm.tx_env().ext.effective_gas_price;
                instance.write(a(0) as u32, &price.to_be_bytes::<32>())?;
                none
            }
            "tx_ink_price" => {
                instance.buy_ink(H)?;
                Ok(vec![u64::from(self.params.ink_price)])
            }
            "tx_origin" => {
                instance.buy_ink(H + PTR)?;
                let origin = self.evm.tx_env().origin;
                instance.write(a(0) as u32, origin.as_slice())?;
                none
            }
            "pay_for_memory_grow" => {
                let pages = a(0) as u32;
                if self.arbos >= 59 && pages > 65_535 {
                    return instance.require_ink(u64::MAX).map(|_| Vec::new());
                }
                let pages = (pages % 65_536) as u16;
                if pages == 0 {
                    instance.buy_ink(H)?;
                    return none;
                }
                let ext = self.evm.ext_mut();
                let (open, ever) = (ext.stylus_open_pages, ext.stylus_ever_pages);
                let (cost, new_open, new_ever) = memory_charge(&self.params, open, ever, pages);
                ext.stylus_open_pages = new_open;
                ext.stylus_ever_pages = new_ever;
                let cost = if self.arbos >= 59 && self.params.page_limit > 0 && new_open > self.params.page_limit {
                    u64::MAX
                } else {
                    cost
                };
                self.buy_gas(instance, cost)?;
                none
            }
            other => Err(Trap::Fatal(format!("host function {other}"))),
        }
    }
}
