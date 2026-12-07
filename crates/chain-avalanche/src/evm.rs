//! The C-Chain's EVM on evm2: geth v1.13.15's (libevm) with coreth's hooks
//! (`graft/coreth/params/hooks_libevm.go`, `vms/saevm/cchain/libevm`):
//!
//! - storage keys partitioned (`extstate`): the EVM's `SLOAD`/`SSTORE` clear the low bit of a
//!   key's first byte, leaving keys with it set to multicoin balances (an asset's id with the bit
//!   set). Before Apricot Phase 1, `SSTORE`'s net metering read the original value at the raw key
//!   (`GetCommittedState` skipped the transformation), which is zero for every key with the bit
//!   set; gas and refunds follow from that;
//! - no gas refunds from Apricot Phase 1, and from Helicon every transaction consumes at least
//!   half its gas limit (`MinimumGasConsumption`, λ = 2);
//! - the whole fee, base fee included, to the coinbase (the blackhole address);
//! - `DIFFICULTY` reads 1: the difficulty before Durango, the randomness after (both are 1);
//! - from Apricot Phase 2 the native asset precompiles at `0x0100…0000`–`…0002` (live only in
//!   Apricot Phase 2 to Pre-6 and Apricot Phase 6 to Banff, reverting otherwise), all warm; from
//!   Granite P-256 verification at `0x100` (EIP-7951's); from Durango Warp ([`crate::warp`]),
//!   callable but not warm, with predicates priced as intrinsic gas;
//! - delegate calls into the native asset and Warp precompiles revert from Granite, and invalidate
//!   the transaction from unix 1754107200 until then.
//!
//! No blob or set-code transactions.

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, B256, Bytes, U256, address};
use evm2::ethereum::{TxEnvelope, eip1559, eip2930, legacy};
use evm2::evm::PrewarmSet;
use evm2::evm::handler::{GasSettlement, TxHandlerHooks};
use evm2::evm::precompile::{PrecompileOutput, PrecompileProvider};
use evm2::interpreter::{GasTracker, Host, Message, MessageKind, op};
use evm2::precompiles::{
    MovePrecompileError, P256VERIFY_OSAKA, Precompile, PrecompileError, PrecompileHalt, PrecompileId, PrecompileMap,
    Precompiles,
};
use evm2::registry::{HandlerResult, TxRegistry, handler};
use evm2::{EvmConfig, EvmConfigSelector, EvmFeatures, EvmTypesHost, ExecutionConfig, OpcodeConfig, SpecId, TxResult};
use reth_evm_ethereum::EvmFactory;

use crate::chainspec::Rules;
use crate::gastime::ceil_div;
use crate::warp;

/// The genesis contract and blackhole (every block's coinbase); reverts from Apricot Phase 2.
pub const BLACKHOLE: Address = address!("0x0100000000000000000000000000000000000000");
pub const NATIVE_ASSET_BALANCE: Address = address!("0x0100000000000000000000000000000000000001");
pub const NATIVE_ASSET_CALL: Address = address!("0x0100000000000000000000000000000000000002");
pub const P256_VERIFY: Address = address!("0x0000000000000000000000000000000000000100");

/// From this time until Granite, delegate calls into the C-Chain's precompiles invalidate the
/// transaction (`InvalidateDelegateUnix`, 2025-08-02 04:00 UTC).
pub const INVALIDATE_DELEGATE_UNIX: u64 = 1_754_107_200;

/// SAE's λ: a transaction consumes at least `ceil(limit / λ)` gas.
pub const LAMBDA: u64 = 2;

const ASSET_BALANCE_COST: u64 = 2_100;
const ASSET_CALL_COST: u64 = 20_000;
const CALL_NEW_ACCOUNT_GAS: u64 = 25_000;
const TX_ACCESS_LIST_ADDRESS_GAS: u64 = 2_400;
const TX_ACCESS_LIST_STORAGE_KEY_GAS: u64 = 1_900;

/// The partition bit: the low bit of a storage key's first (most significant) byte.
const PARTITION_BIT: usize = 248;

/// The slot an EVM key reads and writes (`extstate.storageKey`).
pub fn storage_key(key: U256) -> U256 {
    key & !(U256::from(1) << PARTITION_BIT)
}

/// The slot holding an asset's balance (`assetBalanceKey`).
pub fn asset_key(asset: B256) -> U256 {
    U256::from_be_bytes(asset.0) | (U256::from(1) << PARTITION_BIT)
}

/// The C-Chain's EVM rules: Ethereum's spec of the block, or Istanbul before Apricot Phase 1
/// with its raw-key `SSTORE` metering. The C-Chain's own upgrades travel in the block
/// environment ([`AvalancheBlockExt`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AvalancheSpecId {
    PreApricotPhase1,
    Ethereum(SpecId),
}

impl From<AvalancheSpecId> for SpecId {
    fn from(spec: AvalancheSpecId) -> Self {
        match spec {
            AvalancheSpecId::PreApricotPhase1 => SpecId::ISTANBUL,
            AvalancheSpecId::Ethereum(spec) => spec,
        }
    }
}

impl AvalancheSpecId {
    pub fn new(spec: SpecId, rules: &Rules) -> Self {
        if rules.ap1 { Self::Ethereum(spec) } else { Self::PreApricotPhase1 }
    }
}

/// The C-Chain upgrades of the block being executed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AvalancheBlockExt {
    pub rules: Rules,
    /// The block's timestamp (for the delegate-call cut-off).
    pub timestamp: u64,
}

/// What the C-Chain's precompiles need across a block: the network's ids, the header's Warp
/// predicate results, and the running transaction's hash and Warp predicates.
#[derive(Clone, Debug, Default)]
pub struct AvalancheEvmExt {
    pub network_id: u32,
    pub blockchain_id: B256,
    pub warp_results: Arc<warp::BlockResults>,
    pub tx_hash: B256,
    pub warp_predicates: Vec<Vec<B256>>,
}

/// The held-asset flag (`heldXChainAsset`) as an account extension: coreth's state account
/// extra, true. False is an empty extension (an empty string in the leaf, under alloy-trie's
/// always-extended switch).
pub fn held_x_chain_asset() -> evm2::evm::AccountExtension {
    evm2::evm::AccountExtension::copy_from_slice(&[0x01])
}

/// The C-Chain's EVM types.
#[derive(Clone, Copy, Debug)]
pub struct AvalancheEvmTypes(());

impl EvmTypesHost for AvalancheEvmTypes {
    type ConfigSelector = AvalancheConfigSelector;
    type SpecId = AvalancheSpecId;
    type Tx = TxEnvelope;
    type EvmExt = AvalancheEvmExt;
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = ();
    type BlockEnvExt = AvalancheBlockExt;
    type Host<'a> = evm2::Evm<'a, Self>;
}

/// The instruction tables: Ethereum's for `SPEC` with partitioned storage keys, and before
/// Apricot Phase 1 the raw-key `SSTORE` metering (`TABLE`).
#[derive(Clone, Copy, Debug)]
pub struct AvalancheConfig<const SPEC: u32, const TABLE: u32>(());

const TABLE_PARTITIONED: u32 = 0;
const TABLE_PRE_AP1: u32 = 1;

impl<const SPEC: u32, const TABLE: u32> EvmConfig<AvalancheEvmTypes> for AvalancheConfig<SPEC, TABLE> {
    const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(SPEC).unwrap();
    const OPCODE_CONFIG: &'static OpcodeConfig<AvalancheEvmTypes> = &opcode_config::<SPEC, TABLE>();
}

const fn opcode_config<const SPEC: u32, const TABLE: u32>() -> OpcodeConfig<AvalancheEvmTypes> {
    let mut config = OpcodeConfig::<AvalancheEvmTypes>::base::<AvalancheConfig<SPEC, TABLE>>();
    config.set_instruction::<storage::sload>(op::SLOAD, config.static_gas(op::SLOAD));
    if TABLE == TABLE_PRE_AP1 {
        config.set_instruction::<storage::sstore_pre_ap1>(op::SSTORE, config.static_gas(op::SSTORE));
    } else {
        config.set_instruction::<storage::sstore>(op::SSTORE, config.static_gas(op::SSTORE));
    }
    config
}

/// Selects [`AvalancheConfig`] for each spec.
#[derive(Clone, Copy, Debug)]
pub struct AvalancheConfigSelector(());

macro_rules! ethereum_execution_config {
    ([$spec_id:ident] $($spec:ident $name:ident,)*) => {
        match $spec_id {
            $(SpecId::$spec => {
                ExecutionConfig::for_config::<AvalancheConfig<{ SpecId::$spec as u32 }, TABLE_PARTITIONED>>()
            })*
            spec => unreachable!("evm2 lists every spec in `for_each_spec`, not {spec:?}"),
        }
    };
}

impl EvmConfigSelector<AvalancheEvmTypes> for AvalancheConfigSelector {
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = AvalancheConfig<BASE_SPEC_ID, CUSTOM_SPEC_ID>;

    fn execution_config(spec_id: AvalancheSpecId) -> ExecutionConfig<AvalancheEvmTypes> {
        match spec_id {
            AvalancheSpecId::PreApricotPhase1 => {
                ExecutionConfig::for_config::<AvalancheConfig<{ SpecId::ISTANBUL as u32 }, TABLE_PRE_AP1>>()
            }
            AvalancheSpecId::Ethereum(spec) => evm2::for_each_spec!([spec] ethereum_execution_config),
        }
    }
}

/// evm2's `#[instruction]` macro expands to `unsafe` code (splitting the gas counter from the
/// interpreter state); the instructions below only use each through its own reference.
#[allow(unsafe_code)]
mod storage {
    use evm2::EvmFeatures;
    use evm2::evm::SStore;
    use evm2::interpreter::instructions::sstore_with;
    use evm2::interpreter::{Host, InstrStop};
    use evm2::version::GasId;
    use evm2_macros::instruction;

    use super::{AvalancheEvmTypes, storage_key};

    /// `SLOAD` of the partitioned key.
    #[instruction(EvmTypes = AvalancheEvmTypes, dynamic_gas)]
    pub(super) fn sload(cx: _, [key]: [Word]) -> Result<out> {
        let key = storage_key(*key);
        let additional_cold_cost = cx.state.gas_params().get(GasId::ColdStorageAdditionalCost);
        let skip_cold_load = cx.state.feature(EvmFeatures::EIP2929) && cx.gas.remaining() < additional_cold_cost;
        let destination = &cx.state.message().destination;
        let load = cx.state.host().sload(destination, &key, skip_cold_load).map_err(|error| cx.state.fail(error))?;
        if load.is_cold {
            cx.gas.spend(additional_cold_cost)?;
        }
        *out = load.value;
    }

    /// `SSTORE` to the partitioned key.
    #[instruction(EvmTypes = AvalancheEvmTypes, dynamic_gas)]
    pub(super) fn sstore(cx: _, [key, value]: [Word]) -> Result {
        let key = storage_key(*key);
        sstore_with(cx.gas, cx.state, &key, value, |_, _, _, _| Ok(()))
    }

    /// `SSTORE` before Apricot Phase 1: written to the partitioned key, metered (EIP-2200) with
    /// the original value read at the raw key.
    #[instruction(EvmTypes = AvalancheEvmTypes, dynamic_gas)]
    pub(super) fn sstore_pre_ap1(cx: _, [key, value]: [Word]) -> Result {
        if cx.state.message().is_static() {
            return Err(InstrStop::StateChangeDuringStaticCall);
        }
        let params = *cx.state.gas_params();
        if cx.gas.remaining() <= params.get(GasId::CallStipend) {
            return Err(InstrStop::ReentrancySentryOOG);
        }
        cx.gas.spend(params.get(GasId::SstoreStatic))?;
        let raw = *key;
        let partitioned = storage_key(raw);
        let destination = cx.state.message().destination;
        let written =
            cx.state.host().sstore(&destination, &partitioned, value, false).map_err(|error| cx.state.fail(error))?;
        let original = if raw == partitioned {
            written.original_value
        } else {
            cx.state
                .host()
                .state_mut()
                .read_committed_storage(&destination, &raw)
                .map_err(|error| cx.state.fail(error))?
        };
        let metered = SStore { original_value: original, ..written };
        cx.gas.spend(params.sstore_dynamic_gas(true, &metered))?;
        cx.gas.record_refund(params.sstore_refund(true, &metered));
    }
}

/// A precompile's halt (the caller loses the call's gas).
fn halt(reason: &'static str) -> PrecompileError {
    PrecompileError::Halt(PrecompileHalt::Other(Cow::Borrowed(reason)))
}

/// The native asset and Warp precompiles' delegate-call rule (`makePrecompile`): `Ok(false)` to
/// run, `Ok(true)` to revert having taken all the gas (Granite on), an error to invalidate the
/// transaction (from [`INVALIDATE_DELEGATE_UNIX`]).
fn delegated(
    evm: &evm2::Evm<'_, AvalancheEvmTypes>,
    message: &Message<AvalancheEvmTypes>,
) -> Result<bool, PrecompileError> {
    if !matches!(message.kind, MessageKind::DelegateCall | MessageKind::CallCode) {
        return Ok(false);
    }
    let block = evm.block().ext;
    if block.rules.granite {
        return Ok(true);
    }
    if block.timestamp >= INVALIDATE_DELEGATE_UNIX {
        return Err(PrecompileError::Fatal(
            "a C-Chain precompile called by delegation invalidates the transaction".into(),
        ));
    }
    Ok(false)
}

fn revert_all(gas: &mut GasTracker) -> Result<PrecompileOutput, PrecompileError> {
    gas.spend_all();
    Err(PrecompileError::Revert(Bytes::new()))
}

fn deprecated(
    evm: &mut evm2::Evm<'_, AvalancheEvmTypes>,
    message: &Message<AvalancheEvmTypes>,
    gas: &mut GasTracker,
) -> Result<PrecompileOutput, PrecompileError> {
    if delegated(evm, message)? {
        return revert_all(gas);
    }
    Err(PrecompileError::Revert(Bytes::new()))
}

/// An address's balance of an asset (`GetAssetBalance`): its slot, read without loading it.
fn asset_balance(
    evm: &mut evm2::Evm<'_, AvalancheEvmTypes>,
    address: &Address,
    asset: B256,
) -> Result<U256, PrecompileError> {
    Ok(evm.state_mut().storage_slot_untracked(address, &asset_key(asset))?)
}

fn set_asset_balance(
    evm: &mut evm2::Evm<'_, AvalancheEvmTypes>,
    address: &Address,
    asset: B256,
    balance: U256,
) -> Result<(), PrecompileError> {
    evm.state_mut().storage(address)?.into_slot(asset_key(asset))?.set(balance);
    Ok(())
}

/// `0x0100…0001`: an address's balance of an asset, 2,100 gas; a malformed input reverts.
fn native_asset_balance(
    evm: &mut evm2::Evm<'_, AvalancheEvmTypes>,
    message: &Message<AvalancheEvmTypes>,
    gas: &mut GasTracker,
) -> Result<PrecompileOutput, PrecompileError> {
    if delegated(evm, message)? {
        return revert_all(gas);
    }
    gas.spend(ASSET_BALANCE_COST).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
    let input = evm.message_input(message).to_vec();
    if input.len() != 52 {
        return Err(PrecompileError::Revert(Bytes::new()));
    }
    let address = Address::from_slice(&input[..20]);
    let asset = B256::from_slice(&input[20..52]);
    let balance = asset_balance(evm, &address, asset)?;
    Ok(PrecompileOutput::new(Bytes::from(balance.to_be_bytes::<32>().to_vec())))
}

/// `0x0100…0002`: moves an asset to an address, then calls it with the rest of the gas as the
/// caller (`NativeAssetCall.run` with libevm's caller proxying and legacy call gas).
fn native_asset_call(
    evm: &mut evm2::Evm<'_, AvalancheEvmTypes>,
    message: &Message<AvalancheEvmTypes>,
    gas: &mut GasTracker,
) -> Result<PrecompileOutput, PrecompileError> {
    if delegated(evm, message)? {
        return revert_all(gas);
    }
    gas.spend(ASSET_CALL_COST).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
    if message.is_static() {
        return Err(PrecompileError::Revert(Bytes::new()));
    }
    let input = evm.message_input(message).to_vec();
    if input.len() < 84 {
        return Err(PrecompileError::Revert(Bytes::new()));
    }
    let to = Address::from_slice(&input[..20]);
    let asset = B256::from_slice(&input[20..52]);
    let amount = U256::from_be_slice(&input[52..84]);
    let call_data = Bytes::from(input[84..].to_vec());
    // The precompile's caller, as libevm's `EVMSemantic` addresses name it.
    let caller = message.caller;
    let from_balance = asset_balance(evm, &caller, asset)?;
    if !amount.is_zero() && from_balance < amount {
        return Err(halt("insufficient asset balance"));
    }
    // A failure below reverts this frame, as the snapshot geth takes here and its caller's
    // revert do.
    if evm.state_mut().account_info_untracked(&to)?.is_none() {
        gas.spend(CALL_NEW_ACCOUNT_GAS).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
        evm.state_mut().account(&to)?.touch();
    }
    // `SubAssetBalance` then `AddAssetBalance` (which, for zero, only touches the account).
    if !amount.is_zero() {
        set_asset_balance(evm, &caller, asset, from_balance - amount)?;
        let to_balance = asset_balance(evm, &to, asset)?;
        // `MarkHeldXChainAsset`, journaled as libevm's `SetExtra` is.
        {
            let mut account = evm.state_mut().account(&to)?;
            if account.get().is_none_or(|info| info.extension.is_empty()) {
                account.set_extension(held_x_chain_asset());
            }
        }
        set_asset_balance(evm, &to, asset, to_balance + amount)?;
    } else {
        evm.state_mut().account(&to)?.touch();
    }
    // The call: all the remaining gas, no call charges, as the precompile's caller (the
    // delegating account for a delegate call); at the depth a direct call would run.
    let proxied = if message.kind == MessageKind::DelegateCall { message.destination } else { message.caller };
    let code = evm.load_account(&to, true, false).map_err(|_| halt("loading the callee"))?.code;
    let child_gas = gas.remaining();
    let mut call = Message::<AvalancheEvmTypes> {
        kind: MessageKind::Call,
        depth: message.depth,
        gas_limit: child_gas,
        destination: to,
        call_target: to,
        caller: proxied,
        input: call_data.into(),
        value: U256::ZERO,
        code,
        code_address: to,
        caller_is_static: false,
        ..Default::default()
    };
    gas.spend(child_gas).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
    let result = evm.execute_message(&mut call)?;
    let stop = result.stop;
    gas.merge_child_gas(result.gas, stop);
    if stop.is_success() {
        return Ok(PrecompileOutput::new(result.output));
    }
    if stop.is_revert() {
        return Err(PrecompileError::Revert(result.output));
    }
    gas.spend_all();
    Err(halt("the native asset call's callee failed"))
}

/// `0x0200…0005`: Warp ([`warp::run`]).
fn warp_precompile(
    evm: &mut evm2::Evm<'_, AvalancheEvmTypes>,
    message: &Message<AvalancheEvmTypes>,
    gas: &mut GasTracker,
) -> Result<PrecompileOutput, PrecompileError> {
    if delegated(evm, message)? {
        return revert_all(gas);
    }
    let input = evm.message_input(message).to_vec();
    let rules = evm.block().ext.rules;
    let ext = evm.ext();
    let ctx = warp::Context {
        network_id: ext.network_id,
        blockchain_id: ext.blockchain_id,
        granite: rules.granite,
        tx_hash: ext.tx_hash,
        predicates: &ext.warp_predicates,
        results: &ext.warp_results,
    };
    match warp::run(&ctx, message.caller, &input, gas.remaining(), message.is_static()) {
        warp::Outcome::Return { output, gas_used, log } => {
            gas.spend(gas_used).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
            if let Some(log) = log {
                evm.log(log);
            }
            Ok(PrecompileOutput::new(output.into()))
        }
        warp::Outcome::Halt => Err(halt("warp")),
    }
}

fn custom(
    address: Address,
    name: &'static str,
    f: evm2::precompiles::PrecompileFn<AvalancheEvmTypes>,
) -> Precompile<AvalancheEvmTypes> {
    Precompile::new(address, PrecompileId::Custom(Cow::Borrowed(name)), f)
}

#[allow(non_snake_case)]
fn GENESIS_DEPRECATED() -> Precompile<AvalancheEvmTypes> {
    custom(BLACKHOLE, "avalanche-genesis", deprecated)
}
#[allow(non_snake_case)]
fn NATIVE_ASSET_BALANCE_DEPRECATED() -> Precompile<AvalancheEvmTypes> {
    custom(NATIVE_ASSET_BALANCE, "avalanche-native-asset-balance", deprecated)
}
#[allow(non_snake_case)]
fn NATIVE_ASSET_CALL_DEPRECATED() -> Precompile<AvalancheEvmTypes> {
    custom(NATIVE_ASSET_CALL, "avalanche-native-asset-call", deprecated)
}
#[allow(non_snake_case)]
fn NATIVE_ASSET_BALANCE_LIVE() -> Precompile<AvalancheEvmTypes> {
    custom(NATIVE_ASSET_BALANCE, "avalanche-native-asset-balance", native_asset_balance)
}
#[allow(non_snake_case)]
fn NATIVE_ASSET_CALL_LIVE() -> Precompile<AvalancheEvmTypes> {
    custom(NATIVE_ASSET_CALL, "avalanche-native-asset-call", native_asset_call)
}

/// The C-Chain's own precompile sets (`currentPrecompiles`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AvalancheSet {
    None,
    /// Apricot Phase 2, and Apricot Phase 6 to Banff: the asset precompiles live.
    Live,
    /// Pre-6, and Banff on: all reverting.
    Deprecated,
    /// Granite on: reverting, and P-256.
    Granite,
}

impl AvalancheSet {
    fn of(rules: &Rules) -> Self {
        if rules.granite {
            Self::Granite
        } else if rules.banff {
            Self::Deprecated
        } else if rules.ap6 {
            Self::Live
        } else if rules.pre6 {
            Self::Deprecated
        } else if rules.ap2 {
            Self::Live
        } else {
            Self::None
        }
    }
}

/// The precompiles of a block: Ethereum's for its spec, the C-Chain's for its upgrades, and Warp
/// from Durango (outside the warm set, as libevm's override is).
#[derive(Clone, Debug)]
pub struct AvalanchePrecompiles {
    map: Precompiles<AvalancheEvmTypes>,
    warp: bool,
}

fn precompile_map(spec: SpecId, set: AvalancheSet) -> &'static PrecompileMap<AvalancheEvmTypes> {
    type Cache =
        std::sync::Mutex<std::collections::HashMap<(SpecId, AvalancheSet), &'static PrecompileMap<AvalancheEvmTypes>>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().expect("the precompile cache isn't poisoned");
    cache.entry((spec, set)).or_insert_with(|| {
        let mut map = Precompiles::<AvalancheEvmTypes>::base(spec).as_map().clone();
        let entries: Vec<Precompile<AvalancheEvmTypes>> = match set {
            AvalancheSet::None => vec![],
            AvalancheSet::Live => vec![GENESIS_DEPRECATED(), NATIVE_ASSET_BALANCE_LIVE(), NATIVE_ASSET_CALL_LIVE()],
            AvalancheSet::Deprecated => {
                vec![GENESIS_DEPRECATED(), NATIVE_ASSET_BALANCE_DEPRECATED(), NATIVE_ASSET_CALL_DEPRECATED()]
            }
            AvalancheSet::Granite => vec![
                GENESIS_DEPRECATED(),
                NATIVE_ASSET_BALANCE_DEPRECATED(),
                NATIVE_ASSET_CALL_DEPRECATED(),
                P256VERIFY_OSAKA().with_address(P256_VERIFY),
            ],
        };
        map.extend(entries);
        Box::leak(Box::new(map))
    })
}

impl AvalanchePrecompiles {
    pub fn new(spec: SpecId, rules: &Rules) -> Self {
        Self {
            map: Precompiles::new(Cow::Borrowed(precompile_map(spec, AvalancheSet::of(rules)))),
            warp: rules.durango,
        }
    }
}

impl PrecompileProvider<AvalancheEvmTypes> for AvalanchePrecompiles {
    fn addresses(&self) -> Vec<Address> {
        self.map.addresses()
    }

    fn warm_addresses(&self, warm: &mut PrewarmSet) {
        self.map.warm_addresses(warm);
    }

    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        let mut ids = self.map.precompile_ids();
        if self.warp {
            ids.push((warp::ADDRESS, PrecompileId::Custom(Cow::Borrowed("avalanche-warp"))));
        }
        ids
    }

    fn contains(&self, address: &Address) -> bool {
        (self.warp && *address == warp::ADDRESS) || self.map.contains(address)
    }

    fn move_precompiles(&mut self, moves: &[(Address, Address)]) -> Result<(), MovePrecompileError> {
        self.map.move_precompiles(moves)
    }

    fn execute(
        &mut self,
        evm: &mut evm2::Evm<'_, AvalancheEvmTypes>,
        message: &Message<AvalancheEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<Result<PrecompileOutput, PrecompileError>> {
        if self.warp && message.call_target == warp::ADDRESS {
            return Some(warp_precompile(evm, message, gas));
        }
        self.map.execute(evm, message, gas)
    }
}

/// The C-Chain's transaction rules on evm2's Ethereum handlers.
#[derive(Clone, Copy, Debug, Default)]
pub struct AvalancheHooks;

/// An access list's intrinsic gas from Durango (`AccessListGasWithPredicates`): Warp entries pay
/// for verifying their predicates, others the usual price.
pub fn access_list_gas(list: &alloy_eips::eip2930::AccessList, granite: bool) -> Result<u64, warp::GasError> {
    let mut gas: u64 = 0;
    for item in list.iter() {
        let cost = if item.address == warp::ADDRESS {
            warp::predicate_gas(&item.storage_keys, granite).map_err(warp::GasError)?
        } else {
            TX_ACCESS_LIST_ADDRESS_GAS + item.storage_keys.len() as u64 * TX_ACCESS_LIST_STORAGE_KEY_GAS
        };
        gas = gas
            .checked_add(cost)
            .ok_or(warp::GasError(crate::codec::CodecError::Invalid("access list gas overflow")))?;
    }
    Ok(gas)
}

fn invalid(reason: impl std::fmt::Display) -> evm2::registry::HandlerError {
    evm2::registry::HandlerError::External(reason.to_string().into())
}

impl TxHandlerHooks<AvalancheEvmTypes> for AvalancheHooks {
    fn adjust_intrinsic_gas(
        host: &mut evm2::Evm<'_, AvalancheEvmTypes>,
        envelope: &TxEnvelope,
        intrinsic: &mut u64,
        _initial_state_gas: &mut u64,
        _floor_gas: &mut u64,
    ) -> HandlerResult<()> {
        let rules = host.block().ext.rules;
        let Some(list) = envelope.access_list().filter(|_| rules.durango) else { return Ok(()) };
        let standard = list.len() as u64 * TX_ACCESS_LIST_ADDRESS_GAS
            + list.iter().map(|i| i.storage_keys.len() as u64).sum::<u64>() * TX_ACCESS_LIST_STORAGE_KEY_GAS;
        let gas = access_list_gas(list, rules.granite).map_err(invalid)?;
        *intrinsic =
            intrinsic.saturating_sub(standard).checked_add(gas).ok_or_else(|| invalid("intrinsic gas overflow"))?;
        Ok(())
    }

    fn before_execution(
        host: &mut evm2::Evm<'_, AvalancheEvmTypes>,
        envelope: &TxEnvelope,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        evm2::ethereum::charge_upfront(host, caller, upfront_fee)?;
        let rules = host.block().ext.rules;
        let mut predicates = Vec::new();
        if let Some(list) = envelope.access_list() {
            // geth warms the raw keys; this EVM reads the partitioned ones.
            for item in list.iter() {
                host.state_mut().prewarm_storage(
                    &item.address,
                    item.storage_keys.iter().map(|k| storage_key(U256::from_be_bytes(k.0))),
                );
                if rules.durango && item.address == warp::ADDRESS {
                    predicates.push(item.storage_keys.clone());
                }
            }
        }
        // The block executor sets the transaction's hash (evm2's envelopes don't carry it).
        host.ext_mut().warp_predicates = predicates;
        Ok(())
    }

    fn settle_transaction(
        host: &mut evm2::Evm<'_, AvalancheEvmTypes>,
        _envelope: &TxEnvelope,
        gas: GasSettlement<AvalancheEvmTypes>,
    ) -> HandlerResult<TxResult<AvalancheEvmTypes>> {
        let (caller, gas_price, gas_limit) = (gas.caller, gas.gas_price, gas.gas_limit);
        let mut result = evm2::ethereum::finalize_gas(host, gas)?;
        let rules = host.block().ext.rules;
        if rules.ap1 {
            result.refunded = 0;
        }
        if rules.helicon {
            result.floor_gas = result.floor_gas.max(ceil_div(gas_limit, LAMBDA));
        }
        if host.feature(EvmFeatures::FEE_CHARGE) {
            let gas_used = result.tx_gas_used();
            host.state_mut().account(&caller)?.add_balance(U256::from(gas_limit - gas_used) * gas_price);
            let beneficiary = host.block().beneficiary;
            host.state_mut().account(&beneficiary)?.add_balance(U256::from(gas_used) * gas_price);
        }
        Ok(result)
    }
}

/// Legacy transactions, access lists from Berlin and dynamic fees from London, on
/// [`AvalancheHooks`].
pub fn tx_registry(spec: SpecId) -> TxRegistry<AvalancheEvmTypes, TxResult<AvalancheEvmTypes>> {
    type T = AvalancheEvmTypes;
    let mut registry = TxRegistry::new().with_handler(
        0,
        TxEnvelope::as_legacy,
        handler(legacy::prepare_with_hooks::<T, AvalancheHooks>, legacy::execute_prepared::<T, AvalancheHooks>),
    );
    if spec.enables(SpecId::BERLIN) {
        registry.register(
            1,
            TxEnvelope::as_eip2930,
            handler(eip2930::prepare_with_hooks::<T, AvalancheHooks>, eip2930::execute_prepared::<T, AvalancheHooks>),
        );
    }
    if spec.enables(SpecId::LONDON) {
        registry.register(
            2,
            TxEnvelope::as_eip1559,
            handler(eip1559::prepare_with_hooks::<T, AvalancheHooks>, eip1559::execute_prepared::<T, AvalancheHooks>),
        );
    }
    registry
}

/// Builds C-Chain EVMs.
#[derive(Clone, Copy, Debug, Default)]
pub struct AvalancheEvmFactory;

impl EvmFactory for AvalancheEvmFactory {
    type Types = AvalancheEvmTypes;
    type SpecId = AvalancheSpecId;

    fn spec_id(&self, spec: SpecId) -> AvalancheSpecId {
        AvalancheSpecId::Ethereum(spec)
    }

    fn tx_registry(&self, spec: AvalancheSpecId) -> TxRegistry<AvalancheEvmTypes, TxResult<AvalancheEvmTypes>> {
        tx_registry(spec.into())
    }

    fn precompiles(&self, spec: AvalancheSpecId) -> Precompiles<AvalancheEvmTypes> {
        Precompiles::base(spec.into())
    }

    fn configure_evm(&self, evm: &mut evm2::Evm<'_, AvalancheEvmTypes>) {
        let rules = evm.block().ext.rules;
        let spec = evm.spec_id();
        evm.set_precompiles(AvalanchePrecompiles::new(spec, &rules));
    }
}

/// `ceil(limit / λ)`, Helicon's least gas a transaction consumes.
pub fn minimum_gas(limit: u64) -> u64 {
    ceil_div(limit, LAMBDA)
}
