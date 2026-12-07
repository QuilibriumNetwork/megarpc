//! Monad's EVM on evm2: Ethereum's (Cancun, Prague from FOUR, Osaka from NINE) with Monad's
//! changes by revision (`category/vm/evm/traits.hpp`, `category/execution/monad` of monad
//! v0.16.7, GPL-3.0):
//!
//! - a transaction pays for its whole gas limit: no refunds, gas used is the limit (or Prague's
//!   calldata floor, never higher), and the beneficiary gets the priority fee on it;
//! - from FOUR, a sender needs only the fee (gas limit × price), not the value, for a valid
//!   transaction: short of the value, the call fails inside execution;
//! - contracts up to 128 KiB (from TWO), initcode up to 256 KiB (from FOUR);
//! - from SEVEN (pricing version 1), cold storage access costs 8,100 and cold account access
//!   10,100, and ecrecover, bn254, blake2f and the KZG point evaluation cost more;
//! - from NINE (MIP-3), memory costs half a gas a word, linearly, and a call stack's frames hold
//!   at most 8 MiB together (patched into vendor/evm2);
//! - no blob transactions, but Cancun's blob opcodes.

use std::borrow::Cow;

use alloy_primitives::{Address, Bytes, U256};
use evm2::ethereum::TxEnvelope;
use evm2::evm::handler::{GasSettlement, TxHandlerHooks};
use evm2::interpreter::GasTracker;
use evm2::precompiles::{PrecompileId, PrecompileMap, PrecompileResult, Precompiles, blake2, bn254};
use evm2::registry::{HandlerResult, TxRegistry, TxRequest, handler};
use evm2::utils::u64_to_address;
use evm2::version::GasId;
use evm2::{
    EvmConfig, EvmConfigSelector, EvmFeatures, EvmTypesHost, ExecutionConfig, OpcodeConfig, SpecId, TxResult, Version,
};
use reth_evm_ethereum::EvmFactory;

use crate::chainspec::{EthRevision, MonadChain, Revision, Rules, SYSTEM_SENDER};
use crate::staking::STAKING_CA;
use crate::staking::storage::Failure;

/// Monad's EVM rules: the Ethereum spec a revision runs on, and the revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MonadSpecId {
    pub eth: SpecId,
    pub revision: Revision,
}

impl From<MonadSpecId> for SpecId {
    fn from(spec: MonadSpecId) -> Self {
        spec.eth
    }
}

impl MonadSpecId {
    pub fn of(revision: Revision) -> Self {
        let eth = match revision.rules().eth {
            EthRevision::Cancun => SpecId::CANCUN,
            EthRevision::Prague => SpecId::PRAGUE,
            EthRevision::Osaka => SpecId::OSAKA,
        };
        Self { eth, revision }
    }

    pub fn at(chain: &MonadChain, timestamp: u64) -> Self {
        Self::of(chain.revision(timestamp))
    }

    pub fn rules(&self) -> Rules {
        self.revision.rules()
    }
}

/// Pricing version 1's cold surcharges (`cold_storage_cost`, `cold_account_cost`) on top of the
/// warm read's 100.
pub const COLD_STORAGE_SURCHARGE_V1: u32 = 8_000;
pub const COLD_ACCOUNT_SURCHARGE_V1: u32 = 10_000;
const WARM_STORAGE_READ: u32 = 100;

/// MIP-3's limit on the memory of a call stack's frames together.
pub const MIP3_MEMORY_STACK_LIMIT: u64 = 8 << 20;

/// The EVM version of a block of `revision` on `chain`: Ethereum's for the revision's spec, with
/// Monad's code limits, cold prices, and (from FOUR) no balance check for the value.
pub fn version_of(chain: &MonadChain, revision: Revision) -> Version {
    let spec = MonadSpecId::of(revision);
    let rules = revision.rules();
    let mut version = Version::new(spec.eth);
    version.chain_id = chain.chain_id;
    version.max_code_size = rules.max_code_size;
    version.max_initcode_size = rules.max_initcode_size;
    if rules.repriced_cold_access {
        let params = &mut version.gas_params;
        // SLOAD's cold surcharge (`ColdStorageAdditionalCost`) and SSTORE's (`ColdStorageCost`,
        // which includes the warm read SSTORE's static gas leaves out).
        params[GasId::ColdStorageAdditionalCost] = COLD_STORAGE_SURCHARGE_V1;
        params[GasId::ColdStorageCost] = COLD_STORAGE_SURCHARGE_V1 + WARM_STORAGE_READ;
        params[GasId::ColdAccountAdditionalCost] = COLD_ACCOUNT_SURCHARGE_V1;
    }
    if rules.mip3 {
        // MIP-3: memory at half a gas a word, and 8 MiB for a call stack's frames together
        // (`memory_cost_from_word_count`, `is_memory_size_in_bound`; vendor/evm2's patch).
        version.gas_params[GasId::MemoryHalfWordPricing] = 1;
        version.memory_stack_limit = MIP3_MEMORY_STACK_LIMIT;
    }
    if rules.revision >= Revision::Four {
        // Validation checks the fee only ([`MonadHooks::before_execution`]).
        version.features.remove(EvmFeatures::BALANCE_CHECK);
    }
    version
}

/// What the block executor tells the EVM about the block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MonadBlockExt {
    pub revision: Revision,
}

/// What the EVM keeps across a block for the reserve balance: who sent and authorized lately, and
/// the running transaction's index, sender, fees and pre-execution checkpoint.
#[derive(Clone, Debug, Default)]
pub struct MonadEvmExt {
    pub ctx: std::sync::Arc<crate::reserve::ChainContext>,
    pub tx_index: usize,
    pub tx_sender: Address,
    pub tx_gas_fees: U256,
    pub checkpoint: Option<evm2::evm::StateCheckpoint>,
}

/// Monad's EVM types: Ethereum's transactions and environment over Monad's rules.
#[derive(Clone, Copy, Debug)]
pub struct MonadEvmTypes(());

impl EvmTypesHost for MonadEvmTypes {
    type ConfigSelector = MonadConfigSelector;
    type SpecId = MonadSpecId;
    type Tx = TxEnvelope;
    type EvmExt = MonadEvmExt;
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = ();
    type BlockEnvExt = MonadBlockExt;
    type Host<'a> = evm2::Evm<'a, Self>;
}

/// The instruction tables: Ethereum's for `SPEC` (`TABLE` is for MIP-8's storage instructions).
#[derive(Clone, Copy, Debug)]
pub struct MonadConfig<const SPEC: u32, const TABLE: u32>(());

/// Ethereum's table.
const TABLE_ETHEREUM: u32 = u32::MAX;
/// MIP-8's storage instructions on Ethereum's table (TEN).
const TABLE_PAGES: u32 = 1;

impl<const SPEC: u32, const TABLE: u32> EvmConfig<MonadEvmTypes> for MonadConfig<SPEC, TABLE> {
    const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(SPEC).unwrap();
    const OPCODE_CONFIG: &'static OpcodeConfig<MonadEvmTypes> = &opcode_config::<SPEC, TABLE>();
}

const fn opcode_config<const SPEC: u32, const TABLE: u32>() -> OpcodeConfig<MonadEvmTypes> {
    let mut config = OpcodeConfig::<MonadEvmTypes>::base::<MonadConfig<SPEC, TABLE>>();
    if TABLE == TABLE_PAGES {
        config.set_instruction::<pages::sload>(evm2::interpreter::op::SLOAD, pages::MIN_STORAGE_GAS as u16);
        config.set_instruction::<pages::sstore>(evm2::interpreter::op::SSTORE, pages::MIN_STORAGE_GAS as u16);
    }
    config
}

/// Selects [`MonadConfig`] for each spec.
#[derive(Clone, Copy, Debug)]
pub struct MonadConfigSelector(());

macro_rules! ethereum_execution_config {
    ([$spec_id:ident] $($spec:ident $name:ident,)*) => {
        match $spec_id {
            $(SpecId::$spec => {
                ExecutionConfig::for_config::<MonadConfig<{ SpecId::$spec as u32 }, TABLE_ETHEREUM>>()
            })*
            spec => unreachable!("evm2 lists every spec in `for_each_spec`, not {spec:?}"),
        }
    };
}

impl EvmConfigSelector<MonadEvmTypes> for MonadConfigSelector {
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = MonadConfig<BASE_SPEC_ID, CUSTOM_SPEC_ID>;

    fn execution_config(spec_id: MonadSpecId) -> ExecutionConfig<MonadEvmTypes> {
        if spec_id.rules().storage_pages {
            return ExecutionConfig::for_config::<MonadConfig<{ SpecId::OSAKA as u32 }, TABLE_PAGES>>();
        }
        let spec = spec_id.eth;
        evm2::for_each_spec!([spec] ethereum_execution_config)
    }
}

/// MIP-8's storage pages (`page_tracker.hpp`, `vm/runtime/storage.cpp`): storage is warm by
/// page of 128 slots, and `SSTORE` costs a base 100, plus 2,800 for a page's first
/// value-changing write in the transaction, plus 17,000 when the page's net growth in slots
/// passes its peak in the transaction. The tracker lives in transient storage under an address no
/// code runs at, so it is per transaction and journaled with the frames, as monad's is.
///
/// evm2's `#[instruction]` macro expands to `unsafe` code (splitting the gas counter from the
/// interpreter state); the instructions below only use each through its own reference.
#[allow(unsafe_code)]
pub mod pages {
    use alloy_primitives::{Address, U256, address, keccak256};
    use evm2::interpreter::{Host, InstrStop};
    use evm2::version::GasId;
    use evm2_macros::instruction;

    use super::MonadEvmTypes;

    /// Where the tracker is kept (an address derived from a hash: no code can be deployed there).
    pub const PAGE_TRACKER: Address = address!("87149dcd671841e46c102cdb944229c06af09928");
    /// `SLOAD`'s and `SSTORE`'s static gas (`minimum_store_gas`): the warm read.
    pub const MIN_STORAGE_GAS: u64 = 100;
    pub const BASE_SSTORE: u64 = 100;
    pub const PAGE_WRITE: u64 = 2_800;
    pub const PAGE_GROWTH: u64 = 17_000;
    /// EIP-2200's sentry.
    const CALL_STIPEND: u64 = 2_300;

    /// A slot's page (`compute_page_key`).
    pub fn page_of(slot: U256) -> U256 {
        slot >> 7
    }

    fn tracker_key(account: &Address, slot: U256) -> U256 {
        let mut preimage = account.to_vec();
        preimage.extend_from_slice(&page_of(slot).to_be_bytes::<32>());
        U256::from_be_bytes(keccak256(preimage).0)
    }

    /// A page's state in the transaction (`PageState`).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    struct PageState {
        accessed: bool,
        dirty: bool,
        peak_growth: i16,
        current_growth: i16,
    }

    impl PageState {
        fn decode(word: U256) -> Self {
            let w = word.as_limbs()[0];
            Self {
                accessed: w & 1 != 0,
                dirty: w & 2 != 0,
                peak_growth: (w >> 16) as u16 as i16,
                current_growth: (w >> 32) as u16 as i16,
            }
        }

        fn encode(self) -> U256 {
            let w = u64::from(self.accessed)
                | (u64::from(self.dirty) << 1)
                | (u64::from(self.peak_growth as u16) << 16)
                | (u64::from(self.current_growth as u16) << 32);
            U256::from(w)
        }
    }

    fn load(host: &mut impl Host<MonadEvmTypes>, account: &Address, slot: U256) -> (U256, PageState) {
        let key = tracker_key(account, slot);
        let state = PageState::decode(host.tload(&PAGE_TRACKER, &key));
        (key, state)
    }

    /// Marks a slot's page accessed; whether it was cold (`access_page`).
    pub fn access_page(host: &mut impl Host<MonadEvmTypes>, account: &Address, slot: U256) -> bool {
        let (key, mut state) = load(host, account, slot);
        if state.accessed {
            return false;
        }
        state.accessed = true;
        host.tstore(&PAGE_TRACKER, &key, &state.encode());
        true
    }

    /// An `SSTORE`'s status (`evmc_storage_status`) from the slot's original, present and new
    /// values.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StorageStatus {
        Assigned,
        Added,
        Deleted,
        Modified,
        DeletedAdded,
        ModifiedDeleted,
        DeletedRestored,
        AddedDeleted,
        ModifiedRestored,
    }

    pub fn storage_status(original: U256, present: U256, new: U256) -> StorageStatus {
        use StorageStatus::*;
        if present == new {
            return Assigned;
        }
        if original == present {
            return if original.is_zero() {
                Added
            } else if new.is_zero() {
                Deleted
            } else {
                Modified
            };
        }
        if original.is_zero() {
            return if new.is_zero() { AddedDeleted } else { Assigned };
        }
        if present.is_zero() {
            return if new == original { DeletedRestored } else { DeletedAdded };
        }
        if new.is_zero() {
            ModifiedDeleted
        } else if new == original {
            ModifiedRestored
        } else {
            Assigned
        }
    }

    /// Records a write to a slot's page: whether it is the page's first value-changing write and
    /// whether the page grew past its peak (`update_page`).
    fn update_page(
        host: &mut impl Host<MonadEvmTypes>,
        account: &Address,
        slot: U256,
        status: StorageStatus,
    ) -> (bool, bool) {
        use StorageStatus::*;
        let (key, mut state) = load(host, account, slot);
        let value_changed = status != Assigned;
        let mut first_page_write = false;
        if !state.dirty {
            first_page_write = value_changed;
            state.dirty = value_changed;
        }
        match status {
            Added | DeletedAdded | DeletedRestored => state.current_growth += 1,
            Deleted | ModifiedDeleted | AddedDeleted => state.current_growth -= 1,
            _ => {}
        }
        let grew = state.current_growth > state.peak_growth;
        if grew {
            state.peak_growth = state.current_growth;
        }
        if value_changed {
            host.tstore(&PAGE_TRACKER, &key, &state.encode());
        }
        (first_page_write, grew)
    }

    /// `SLOAD`, warm by page.
    #[instruction(EvmTypes = MonadEvmTypes, dynamic_gas)]
    pub(super) fn sload(cx: _, [key]: [Word]) -> Result<out> {
        let destination = cx.state.message().destination;
        if access_page(cx.state.host(), &destination, *key) {
            let cold = cx.state.gas_params().get(GasId::ColdStorageAdditionalCost);
            cx.gas.spend(cold)?;
        }
        let load = cx.state.host().sload(&destination, key, false).map_err(|error| cx.state.fail(error))?;
        *out = load.value;
    }

    /// `SSTORE` with MIP-8's prices (no refunds).
    #[instruction(EvmTypes = MonadEvmTypes, dynamic_gas)]
    pub(super) fn sstore(cx: _, [key, value]: [Word]) -> Result {
        if cx.state.message().is_static() {
            return Err(InstrStop::StateChangeDuringStaticCall);
        }
        // The static gas is spent: at most the stipend left before it fails.
        if cx.gas.remaining() + MIN_STORAGE_GAS <= CALL_STIPEND {
            return Err(InstrStop::OutOfGas);
        }
        let destination = cx.state.message().destination;
        if access_page(cx.state.host(), &destination, *key) {
            let cold = cx.state.gas_params().get(GasId::ColdStorageAdditionalCost);
            cx.gas.spend(cold)?;
        }
        let written = cx.state.host().sstore(&destination, key, value, false).map_err(|error| cx.state.fail(error))?;
        let status = storage_status(written.original_value, written.present_value, written.new_value);
        let (first_write, grew) = update_page(cx.state.host(), &destination, *key, status);
        let mut gas = BASE_SSTORE;
        if first_write {
            gas += PAGE_WRITE;
        }
        if grew {
            gas += PAGE_GROWTH;
        }
        cx.gas.spend(gas - MIN_STORAGE_GAS)?;
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn statuses_follow_evmc() {
            let (z, a, b) = (U256::ZERO, U256::from(1), U256::from(2));
            assert_eq!(storage_status(z, z, a), StorageStatus::Added);
            assert_eq!(storage_status(a, a, z), StorageStatus::Deleted);
            assert_eq!(storage_status(a, a, b), StorageStatus::Modified);
            assert_eq!(storage_status(a, z, b), StorageStatus::DeletedAdded);
            assert_eq!(storage_status(a, b, z), StorageStatus::ModifiedDeleted);
            assert_eq!(storage_status(a, z, a), StorageStatus::DeletedRestored);
            assert_eq!(storage_status(z, a, z), StorageStatus::AddedDeleted);
            assert_eq!(storage_status(a, b, a), StorageStatus::ModifiedRestored);
            assert_eq!(storage_status(a, b, b), StorageStatus::Assigned);
            let s = PageState { accessed: true, dirty: false, peak_growth: -3, current_growth: 5 };
            assert_eq!(PageState::decode(s.encode()), s);
        }
    }
}

/// Monad's precompiles for `spec`: Ethereum's for its base spec, P-256 from FOUR (EIP-7951, in
/// Osaka's set from NINE), and pricing version 1's repricing from SEVEN.
pub fn precompiles(spec: MonadSpecId) -> Precompiles<MonadEvmTypes> {
    let rules = spec.rules();
    let mut map: PrecompileMap<MonadEvmTypes> = Precompiles::<MonadEvmTypes>::base(spec.eth).as_map().clone();
    if rules.p256 && !spec.eth.enables(SpecId::OSAKA) {
        map.insert(evm2::precompiles::P256VERIFY_OSAKA());
    }
    if rules.repriced_cold_access {
        map.extend(repriced::precompiles());
    }
    if rules.system_transactions {
        map.insert(evm2::precompiles::Precompile::new(
            STAKING_CA,
            PrecompileId::Custom(Cow::Borrowed("monad-staking")),
            staking_precompile,
        ));
    }
    if rules.mip4 {
        map.insert(evm2::precompiles::Precompile::new(
            crate::reserve::RESERVE_BALANCE_CA,
            PrecompileId::Custom(Cow::Borrowed("monad-reserve-balance")),
            crate::reserve::precompile,
        ));
    }
    Precompiles::new(Cow::Owned(map))
}

/// The staking contract as a precompile (`check_call_monad_precompile`): a plain `CALL` only
/// (any other kind, a static context or a delegated call is rejected, taking all the gas), the
/// method's fixed price, and a failed method reverts with its message having taken all the gas.
fn staking_precompile(
    evm: &mut evm2::Evm<'_, MonadEvmTypes>,
    message: &evm2::interpreter::Message<MonadEvmTypes>,
    gas: &mut GasTracker,
) -> Result<evm2::evm::precompile::PrecompileOutput, evm2::precompiles::PrecompileError> {
    use evm2::precompiles::{PrecompileError, PrecompileHalt};
    let plain_call = message.kind == evm2::interpreter::MessageKind::Call
        && !message.caller_is_static
        && message.code_address == message.destination;
    if !plain_call {
        gas.spend_all();
        return Err(PrecompileError::Halt(PrecompileHalt::Other(Cow::Borrowed("staking: rejected"))));
    }
    let input = evm.message_input(message).to_vec();
    let revision = evm.block().ext.revision;
    let (method, cost, rest) = crate::staking::contract::dispatch(&input, revision);
    if gas.remaining() < cost {
        gas.spend_all();
        return Err(PrecompileError::Halt(PrecompileHalt::OutOfGas));
    }
    let mut contract = crate::staking::contract::StakingContract { state: evm, revision };
    match contract.call(method, rest, &message.caller, message.value) {
        Ok(output) => {
            gas.spend(cost).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
            Ok(evm2::evm::precompile::PrecompileOutput::new(output))
        }
        Err(Failure::State(e)) => Err(PrecompileError::Fatal(e.into())),
        Err(Failure::Fatal(e)) => Err(PrecompileError::Fatal(e.into())),
        Err(failure) => {
            gas.spend_all();
            Err(PrecompileError::Revert(Bytes::from(failure.to_string().into_bytes())))
        }
    }
}

/// Pricing version 1's precompiles (`monad_precompiles_gas_cost_impl.cpp`): each charges what the
/// factor adds to Ethereum's price, then runs evm2's implementation (which charges Ethereum's);
/// any failure takes all of a precompile call's gas, so the order doesn't show.
mod repriced {
    use super::*;

    const ECRECOVER: u64 = 3_000;
    const BN254_ADD: u64 = 150;
    const BN254_MUL: u64 = 6_000;
    const BN254_PAIRING_BASE: u64 = 45_000;
    const BN254_PAIRING_PER_POINT: u64 = 34_000;
    const POINT_EVALUATION: u64 = 50_000;
    /// blake2f's gas per round, and its input's length.
    const BLAKE2F_INPUT: usize = 213;

    fn ecrecover(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        gas.spend(ECRECOVER)?;
        evm2::precompiles::secp256k1::run(input, gas)
    }

    fn bn254_add(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        bn254::run_add(input, 2 * BN254_ADD, gas)
    }

    fn bn254_mul(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        bn254::run_mul(input, 5 * BN254_MUL, gas)
    }

    fn bn254_pairing(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        bn254::run_pair(input, 5 * BN254_PAIRING_PER_POINT, 5 * BN254_PAIRING_BASE, gas)
    }

    fn blake2f(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        let rounds = match input {
            [a, b, c, d, ..] if input.len() == BLAKE2F_INPUT => u64::from(u32::from_be_bytes([*a, *b, *c, *d])),
            _ => 0,
        };
        gas.spend(rounds)?;
        blake2::run(input, gas)
    }

    fn point_evaluation(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        gas.spend(3 * POINT_EVALUATION)?;
        evm2::precompiles::kzg_point_evaluation::run(input, gas)
    }

    const fn at(address: u64) -> Address {
        u64_to_address(address)
    }

    evm2::define_precompiles! {
        const ECRECOVER_V1 = (at(0x01), PrecompileId::EcRec) => ecrecover;
        const BN254_ADD_V1 = (at(0x06), PrecompileId::Bn254Add) => bn254_add;
        const BN254_MUL_V1 = (at(0x07), PrecompileId::Bn254Mul) => bn254_mul;
        const BN254_PAIRING_V1 = (at(0x08), PrecompileId::Bn254Pairing) => bn254_pairing;
        const BLAKE2F_V1 = (at(0x09), PrecompileId::Blake2F) => blake2f;
        const POINT_EVALUATION_V1 = (at(0x0a), PrecompileId::KzgPointEvaluation) => point_evaluation;
    }

    pub(super) fn precompiles() -> [evm2::precompiles::Precompile<MonadEvmTypes>; 6] {
        [ECRECOVER_V1(), BN254_ADD_V1(), BN254_MUL_V1(), BN254_PAIRING_V1(), BLAKE2F_V1(), POINT_EVALUATION_V1()]
    }
}

/// Monad's transaction hooks.
#[derive(Clone, Copy, Debug, Default)]
pub struct MonadHooks;

fn invalid(reason: impl std::fmt::Display) -> evm2::registry::HandlerError {
    evm2::registry::HandlerError::External(reason.to_string().into())
}

impl TxHandlerHooks<MonadEvmTypes> for MonadHooks {
    fn before_execution(
        host: &mut evm2::Evm<'_, MonadEvmTypes>,
        envelope: &TxEnvelope,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        // From FOUR the sender must afford the fee at the effective price, not the value
        // (`validate_monad_transaction`): evm2's balance check, which counts the value at the
        // maximum price, is off.
        if host.block().ext.revision >= Revision::Four && host.feature(EvmFeatures::FEE_CHARGE) {
            let balance = host.state_mut().account(&caller)?.balance();
            if balance < upfront_fee {
                return Err(invalid(format!("insufficient balance for fee: {balance} < {upfront_fee}")));
            }
        }
        evm2::ethereum::charge_upfront(host, caller, upfront_fee)?;
        let revision = host.block().ext.revision;
        if crate::reserve::active(revision) {
            // Where a reserve violation rolls back to: past the fee and the nonce.
            let checkpoint = host.state().checkpoint();
            let ext = host.ext_mut();
            ext.tx_sender = caller;
            ext.tx_gas_fees = upfront_fee;
            ext.checkpoint = Some(checkpoint);
        }
        if revision < Revision::Four {
            host.state_mut().prewarm(&STAKING_CA);
        }
        if revision.rules().storage_pages
            && let Some(list) = alloy_consensus::Transaction::access_list(envelope)
        {
            for item in list.iter() {
                for key in &item.storage_keys {
                    pages::access_page(host, &item.address, U256::from_be_bytes(key.0));
                }
            }
        }
        Ok(())
    }

    fn settle_transaction(
        host: &mut evm2::Evm<'_, MonadEvmTypes>,
        _envelope: &TxEnvelope,
        mut gas: GasSettlement<MonadEvmTypes>,
    ) -> HandlerResult<TxResult<MonadEvmTypes>> {
        // A successful transaction that dipped into a reserve fails, its changes rolled back
        // (`revert_transaction` at the top-level message's end, from FOUR).
        let revision = host.block().ext.revision;
        if crate::reserve::active(revision) && gas.result.is_success() {
            let (sender, fees) = (host.ext().tx_sender, host.ext().tx_gas_fees);
            if crate::reserve::dipped(host, &sender, fees).map_err(invalid)? {
                let checkpoint = host.ext_mut().checkpoint.take().ok_or_else(|| invalid("no reserve checkpoint"))?;
                let features = host.version().features;
                host.state_mut().rollback(checkpoint, features);
                gas.result.stop = evm2::interpreter::InstrStop::Revert;
                gas.result.output = Bytes::new();
                gas.result.created_address = None;
            }
        }
        // The whole gas limit is spent (`charges_gas_limit`, all of mainnet): the limit as the
        // floor makes evm2 settle it so, with no refund and the beneficiary's priority fee on it.
        if revision >= Revision::One {
            gas.floor_gas = gas.gas_limit;
        }
        evm2::ethereum::default_settle_gas(host, gas)
    }
}

/// A legacy transaction: the system sender's (from FOUR) or a user's.
enum Legacy {
    System,
    User(evm2::ethereum::PreparedTx),
}

fn prepare_legacy(req: &mut TxRequest<'_, '_, MonadEvmTypes, alloy_consensus::TxLegacy>) -> HandlerResult<Legacy> {
    if req.host.block().ext.revision >= Revision::Four && req.tx.signer() == SYSTEM_SENDER {
        return Ok(Legacy::System);
    }
    Ok(Legacy::User(evm2::ethereum::legacy::prepare_with_hooks::<MonadEvmTypes, MonadHooks>(req)?))
}

fn execute_legacy(
    req: TxRequest<'_, '_, MonadEvmTypes, alloy_consensus::TxLegacy>,
    prepared: Legacy,
) -> HandlerResult<TxResult<MonadEvmTypes>> {
    match prepared {
        Legacy::User(prepared) => evm2::ethereum::legacy::execute_prepared::<MonadEvmTypes, MonadHooks>(req, prepared),
        Legacy::System => execute_system(req),
    }
}

/// A system transaction (`ExecuteSystemTransaction`): to the staking contract with no gas or
/// price, its nonce the system sender's; it bumps the nonce, touches the contract and runs the
/// system call. Any failure invalidates the block.
fn execute_system(
    req: TxRequest<'_, '_, MonadEvmTypes, alloy_consensus::TxLegacy>,
) -> HandlerResult<TxResult<MonadEvmTypes>> {
    let tx = req.tx.inner();
    let host = req.host;
    if tx.to != alloy_primitives::TxKind::Call(STAKING_CA) {
        return Err(invalid("system transaction not to the staking contract"));
    }
    if tx.gas_limit != 0 || tx.gas_price != 0 {
        return Err(invalid("system transaction with gas"));
    }
    {
        // A missing sender has nonce 0, which the transaction's must then be.
        let mut sender = host.state_mut().account(&SYSTEM_SENDER)?;
        if sender.nonce() != tx.nonce {
            return Err(invalid(format!(
                "system transaction nonce {} isn't the sender's {}",
                tx.nonce,
                sender.nonce()
            )));
        }
        sender.bump_nonce();
    }
    host.state_mut().account(&STAKING_CA)?.add_balance(U256::ZERO);
    let revision = host.block().ext.revision;
    let mut contract = crate::staking::contract::StakingContract { state: host, revision };
    contract.syscall(&tx.input, tx.value).map_err(|e| invalid(format!("system call: {e}")))?;
    Ok(TxResult::<MonadEvmTypes> { status: true, ..Default::default() })
}

/// Ethereum's transaction types without blobs, on [`MonadHooks`]; legacy transactions from the
/// system sender are system transactions (from FOUR).
pub fn tx_registry(spec: SpecId) -> TxRegistry<MonadEvmTypes, TxResult<MonadEvmTypes>> {
    use evm2::ethereum::{eip1559, eip2930, eip7702};
    type T = MonadEvmTypes;
    let mut registry = TxRegistry::new()
        .with_handler(0, TxEnvelope::as_legacy, handler(prepare_legacy, execute_legacy))
        .with_handler(
            1,
            TxEnvelope::as_eip2930,
            handler(eip2930::prepare_with_hooks::<T, MonadHooks>, eip2930::execute_prepared::<T, MonadHooks>),
        )
        .with_handler(
            2,
            TxEnvelope::as_eip1559,
            handler(eip1559::prepare_with_hooks::<T, MonadHooks>, eip1559::execute_prepared::<T, MonadHooks>),
        );
    if spec.enables(SpecId::PRAGUE) {
        registry.register(
            4,
            TxEnvelope::as_eip7702,
            handler(eip7702::prepare_with_hooks::<T, MonadHooks>, eip7702::execute_prepared::<T, MonadHooks>),
        );
    }
    registry
}

/// Builds Monad EVMs.
#[derive(Clone, Copy, Debug, Default)]
pub struct MonadEvmFactory;

impl EvmFactory for MonadEvmFactory {
    type Types = MonadEvmTypes;
    type SpecId = MonadSpecId;

    /// Only for EVMs built from an Ethereum spec alone (reth's simulations): the latest revision on
    /// that spec. Blocks get theirs from their timestamp ([`crate::executor::evm_env`]).
    fn spec_id(&self, spec: SpecId) -> MonadSpecId {
        let revision = if spec.enables(SpecId::OSAKA) {
            Revision::Ten
        } else if spec.enables(SpecId::PRAGUE) {
            Revision::Eight
        } else {
            Revision::Three
        };
        MonadSpecId::of(revision)
    }

    fn tx_registry(&self, spec: MonadSpecId) -> TxRegistry<MonadEvmTypes, TxResult<MonadEvmTypes>> {
        tx_registry(spec.eth)
    }

    fn precompiles(&self, spec: MonadSpecId) -> Precompiles<MonadEvmTypes> {
        precompiles(spec)
    }
}
