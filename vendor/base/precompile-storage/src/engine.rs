//! megarpc: the execution-engine boundary the native precompiles run behind, on evm2.
//!
//! Upstream runs them as alloy-evm `DynPrecompile`s over revm: a call gets an alloy-evm
//! `PrecompileInput` whose `EvmInternals` reach revm's journal. These are the same shapes over
//! evm2's [`Evm`]: [`Journal`] is what `EvmInternals` offered (implemented for every evm2 EVM),
//! [`PrecompileInput`] carries the call, and [`DynPrecompile`], [`PrecompileLookup`] and
//! [`PrecompilesMap`] hold the natives the way alloy-evm's map does (installed ones are warm under
//! EIP-2929, looked-up ones aren't).
//!
//! Account reads report a missing account's code hash as `KECCAK256_EMPTY`, as revm's journal
//! does (evm2 reports zero).

use alloc::{borrow::Cow, boxed::Box, string::String, sync::Arc, vec::Vec};
use core::fmt;
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, Log, U256};
use evm2::bytecode::Bytecode;
use evm2::evm::StateCheckpoint;
use evm2::interpreter::Host;
use evm2::{Evm, EvmTypes};

use crate::{
    gas::{JournalCheckpoint, SStoreResult},
    neutral::{AccountInfo, PrecompileResult},
};

/// A read with whether it was the transaction's first access to it.
#[derive(Clone, Debug)]
pub struct StateLoad<T> {
    pub data: T,
    pub is_cold: bool,
}

/// The journal a native precompile runs against (alloy-evm's `EvmInternals`).
pub trait Journal {
    fn block_number(&self) -> u64;
    fn block_timestamp(&self) -> U256;
    fn block_beneficiary(&self) -> Address;
    fn chain_id(&mut self) -> u64;
    fn tx_origin(&mut self) -> Address;
    /// Loads and warms the account.
    fn load_account(&mut self, address: Address) -> Result<StateLoad<AccountInfo>, String>;
    /// Loads and warms the account with its code.
    fn load_account_code(&mut self, address: Address) -> Result<StateLoad<(B256, Bytecode)>, String>;
    fn sload(&mut self, address: Address, key: U256) -> Result<StateLoad<U256>, String>;
    fn sstore(&mut self, address: Address, key: U256, value: U256) -> Result<StateLoad<SStoreResult>, String>;
    fn tload(&mut self, address: Address, key: U256) -> U256;
    fn tstore(&mut self, address: Address, key: U256, value: U256);
    fn log(&mut self, log: Log);
    fn set_code(&mut self, address: Address, code: Bytecode) -> Result<(), String>;
    fn checkpoint(&mut self) -> JournalCheckpoint;
    fn checkpoint_commit(&mut self);
    fn checkpoint_revert(&mut self, checkpoint: JournalCheckpoint);
}

fn host_error(e: impl fmt::Debug) -> String {
    alloc::format!("{e:?}")
}

fn code_hash(hash: B256) -> B256 {
    if hash == B256::ZERO { KECCAK256_EMPTY } else { hash }
}

impl<'a, T: EvmTypes> Journal for Evm<'a, T> {
    fn block_number(&self) -> u64 {
        self.block().number.saturating_to()
    }

    fn block_timestamp(&self) -> U256 {
        self.block().timestamp
    }

    fn block_beneficiary(&self) -> Address {
        self.block().beneficiary
    }

    fn chain_id(&mut self) -> u64 {
        Host::tx_env(self).chain_id.saturating_to()
    }

    fn tx_origin(&mut self) -> Address {
        Host::tx_env(self).origin
    }

    fn load_account(&mut self, address: Address) -> Result<StateLoad<AccountInfo>, String> {
        let load = Host::load_account(self, &address, false, false).map_err(host_error)?;
        let info = AccountInfo { balance: load.balance, nonce: load.nonce, code_hash: code_hash(load.code_hash) };
        Ok(StateLoad { data: info, is_cold: load.is_cold })
    }

    fn load_account_code(&mut self, address: Address) -> Result<StateLoad<(B256, Bytecode)>, String> {
        let load = Host::load_account(self, &address, true, false).map_err(host_error)?;
        Ok(StateLoad { data: (code_hash(load.code_hash), load.code), is_cold: load.is_cold })
    }

    fn sload(&mut self, address: Address, key: U256) -> Result<StateLoad<U256>, String> {
        let load = Host::sload(self, &address, &key, false).map_err(host_error)?;
        Ok(StateLoad { data: load.value, is_cold: load.is_cold })
    }

    fn sstore(&mut self, address: Address, key: U256, value: U256) -> Result<StateLoad<SStoreResult>, String> {
        let store = Host::sstore(self, &address, &key, &value, false).map_err(host_error)?;
        let data = SStoreResult {
            original_value: store.original_value,
            present_value: store.present_value,
            new_value: store.new_value,
        };
        Ok(StateLoad { data, is_cold: store.is_cold })
    }

    fn tload(&mut self, address: Address, key: U256) -> U256 {
        Host::tload(self, &address, &key)
    }

    fn tstore(&mut self, address: Address, key: U256, value: U256) {
        Host::tstore(self, &address, &key, &value);
    }

    fn log(&mut self, log: Log) {
        let (topics, data) = log.data.split();
        Host::log(self, &log.address, Cow::Owned(topics), Cow::Owned(Vec::from(data)));
    }

    fn set_code(&mut self, address: Address, code: Bytecode) -> Result<(), String> {
        let mut account = self.state_mut().account(&address).map_err(host_error)?;
        account.set_code_slow(code);
        Ok(())
    }

    fn checkpoint(&mut self) -> JournalCheckpoint {
        let checkpoint = self.state().checkpoint();
        JournalCheckpoint { log_i: checkpoint.logs_len(), journal_i: checkpoint.journal_len(), selfdestructed_i: 0 }
    }

    /// evm2's journal is flat: committing a checkpoint is forgetting it.
    fn checkpoint_commit(&mut self) {}

    fn checkpoint_revert(&mut self, checkpoint: JournalCheckpoint) {
        let features = self.version().features;
        self.state_mut().rollback(StateCheckpoint::new(checkpoint.journal_i, checkpoint.log_i), features);
    }
}

/// The journal handle a precompile call carries (alloy-evm's `EvmInternals`).
pub struct EvmInternals<'a>(&'a mut dyn Journal);

impl fmt::Debug for EvmInternals<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EvmInternals")
    }
}

impl<'a> EvmInternals<'a> {
    pub fn new(journal: &'a mut dyn Journal) -> Self {
        Self(journal)
    }
}

impl<'a> core::ops::Deref for EvmInternals<'a> {
    type Target = dyn Journal + 'a;

    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

impl core::ops::DerefMut for EvmInternals<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.0
    }
}

/// One call into a native precompile (alloy-evm's `PrecompileInput`).
#[derive(Debug)]
pub struct PrecompileInput<'a> {
    pub data: &'a [u8],
    pub gas: u64,
    pub reservoir: u64,
    pub caller: Address,
    pub value: U256,
    /// The account whose storage the call runs in.
    pub target_address: Address,
    pub is_static: bool,
    /// The precompile's own address.
    pub bytecode_address: Address,
    pub internals: EvmInternals<'a>,
}

impl PrecompileInput<'_> {
    /// Not a DELEGATECALL or CALLCODE.
    pub fn is_direct_call(&self) -> bool {
        self.target_address == self.bytecode_address
    }
}

type Run = dyn for<'a> Fn(PrecompileInput<'a>) -> PrecompileResult + Send + Sync;

/// A native precompile (alloy-evm's `DynPrecompile`).
#[derive(Clone)]
pub struct DynPrecompile {
    id: String,
    run: Arc<Run>,
}

impl fmt::Debug for DynPrecompile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynPrecompile").field("id", &self.id).finish()
    }
}

impl DynPrecompile {
    pub fn new_stateful<F>(id: impl Into<String>, run: F) -> Self
    where
        F: for<'a> Fn(PrecompileInput<'a>) -> PrecompileResult + Send + Sync + 'static,
    {
        Self { id: id.into(), run: Arc::new(run) }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn call(&self, input: PrecompileInput<'_>) -> PrecompileResult {
        (self.run)(input)
    }
}

/// Finds natives that aren't installed at fixed addresses (alloy-evm's `PrecompileLookup`).
pub trait PrecompileLookup: Send + Sync {
    fn lookup(&self, address: &Address) -> Option<DynPrecompile>;
}

/// The natives in force (alloy-evm's `PrecompilesMap`, without the static table).
#[derive(Clone, Default)]
pub struct PrecompilesMap {
    installed: BTreeMap<Address, DynPrecompile>,
    lookup: Option<Arc<dyn PrecompileLookup>>,
}

impl fmt::Debug for PrecompilesMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrecompilesMap")
            .field("installed", &self.installed.keys().collect::<Vec<_>>())
            .field("lookup", &self.lookup.is_some())
            .finish()
    }
}

impl PrecompilesMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn extend_precompiles<I>(&mut self, precompiles: I)
    where
        I: IntoIterator<Item = (Address, DynPrecompile)>,
    {
        self.installed.extend(precompiles);
    }

    pub fn set_precompile_lookup<L>(&mut self, lookup: L)
    where
        L: PrecompileLookup + 'static,
    {
        self.lookup = Some(Arc::new(lookup));
    }

    /// The installed natives' addresses: warm from a transaction's start (EIP-2929).
    pub fn addresses(&self) -> impl Iterator<Item = &Address> {
        self.installed.keys()
    }

    pub fn get(&self, address: &Address) -> Option<DynPrecompile> {
        if let Some(precompile) = self.installed.get(address) {
            return Some(precompile.clone());
        }
        self.lookup.as_ref().and_then(|lookup| lookup.lookup(address))
    }

    pub fn contains(&self, address: &Address) -> bool {
        self.installed.contains_key(address) || self.get(address).is_some()
    }
}

/// Boxed for `PrecompileLookup` users that build lookups dynamically.
impl PrecompileLookup for Box<dyn PrecompileLookup> {
    fn lookup(&self, address: &Address) -> Option<DynPrecompile> {
        (**self).lookup(address)
    }
}
