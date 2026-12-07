//! Arbitrum's EVM on evm2: geth's (London on Arbitrum One until ArbOS 11) with the Arbitrum geth
//! fork's changes (`core/vm`, LGPL-3.0):
//!
//! - NUMBER is the L1 block number ArbOS keeps, and BLOCKHASH reads its ring of L1 block hashes;
//! - GASPRICE is the price paid (the base fee before ArbOS 9);
//! - ArbOS's precompiles beside Ethereum's, called with the address they act as, the caller and
//!   the value;
//! - every transaction runs through ArbOS's hooks ([`transition`]).

pub mod host;
pub mod internal;
#[cfg(test)]
mod multigas_tests;
pub mod precompiles;
pub mod resources;
pub mod transition;

use alloy_primitives::{Address, B256, U256};
use evm2::precompiles::{PrecompileMap, Precompiles};
use evm2::registry::TxRegistry;
use evm2::{EvmConfig, EvmConfigSelector, EvmTypesHost, ExecutionConfig, OpcodeConfig, SpecId, TxResult, Version};
use reth_evm_ethereum::EvmFactory;

use crate::tx::ArbTxEnvelope;

/// An ArbOS version and the Ethereum rules it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ArbSpecId {
    pub eth: SpecId,
    pub arbos: u64,
}

impl From<ArbSpecId> for SpecId {
    fn from(spec: ArbSpecId) -> Self {
        spec.eth
    }
}

impl ArbSpecId {
    pub fn of(arbos: u64) -> Self {
        // ArbOS 11 brings Shanghai, 20 Cancun, 40 Prague and 50 Osaka (the geth fork's `IsPrague`
        // and `IsOsaka`; its Ethereum precompiles and EIP-7623 floor are Nitro's choice:
        // `precompile_table`, `transition`).
        let eth = if arbos >= 50 {
            SpecId::OSAKA
        } else if arbos >= 40 {
            SpecId::PRAGUE
        } else if arbos >= 20 {
            SpecId::CANCUN
        } else if arbos >= 11 {
            SpecId::SHANGHAI
        } else {
            SpecId::LONDON
        };
        Self { eth, arbos }
    }
}

/// Stylus code prefixes (the geth fork's `state.Stylus*Discriminant`): a classic program
/// (0xEFF000, then the compression dictionary's byte), from ArbOS 30; a program's fragment
/// (0xEFF001) and its root (0xEFF002), from ArbOS 60 (`ArbosVersion_StylusContractLimit`).
pub const STYLUS_PROGRAM_PREFIX: &[u8] = &[0xef, 0xf0, 0x00];
pub const STYLUS_FRAGMENT_PREFIX: &[u8] = &[0xef, 0xf0, 0x01];
pub const STYLUS_ROOT_PREFIX: &[u8] = &[0xef, 0xf0, 0x02];

/// The Stylus code EIP-3541 lets a contract deploy (the geth fork's `IsStylusComponentPrefix`).
fn stylus_components(arbos: u64) -> &'static [&'static [u8]] {
    if arbos >= 60 {
        &[STYLUS_PROGRAM_PREFIX, STYLUS_ROOT_PREFIX, STYLUS_FRAGMENT_PREFIX]
    } else if arbos >= 30 {
        &[STYLUS_PROGRAM_PREFIX]
    } else {
        &[]
    }
}

/// Whether `code` is a Stylus program a call runs (the geth fork's
/// `IsStylusDeployableProgramPrefix`): longer than its prefix.
pub fn is_stylus_program(code: &[u8], arbos: u64) -> bool {
    let has = |prefix: &[u8]| code.len() > prefix.len() && code.starts_with(prefix);
    arbos >= 30 && (has(STYLUS_PROGRAM_PREFIX) || (arbos >= 60 && has(STYLUS_ROOT_PREFIX)))
}

/// Whether `code` is any Stylus component (`IsStylusComponentPrefix`).
pub fn is_stylus_component(code: &[u8], arbos: u64) -> bool {
    stylus_components(arbos).iter().any(|prefix| code.len() > prefix.len() && code.starts_with(prefix))
}

/// The EVM's version for a chain at an ArbOS version.
pub fn version_of(chain_id: u64, spec: ArbSpecId) -> Version {
    let mut version = Version::new(spec.eth);
    version.chain_id = chain_id;
    version.eip3541_exempt_prefixes = stylus_components(spec.arbos);
    // EIP-7623's calldata floor applies only when ArbOS's feature bit is set; the transition
    // applies it itself.
    version.features.remove(evm2::EvmFeatures::EIP7623);
    // Arbitrum has no EIP-7825 cap (ArbOS's own applies) and, from ArbOS 50, a delegation to a
    // precompile runs nothing.
    version.tx_gas_limit_cap = u64::MAX;
    version.eip7702_empty_precompile_delegation = spec.arbos >= 50;
    version
}

/// What each block's environment carries beyond Ethereum's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArbBlockExt {
    /// The ArbOS version at the block's start (the start-block transaction may upgrade it).
    pub arbos: u64,
}

/// What each transaction's environment carries: the L1 block number NUMBER and BLOCKHASH see.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArbTxEnvExt {
    pub l1_block_number: u64,
    /// The transaction's effective price, `min(fee cap, base fee + tip)`, as Stylus's
    /// `tx_gas_price` gives it (GASPRICE gives the base fee).
    pub effective_gas_price: U256,
}

/// ArbOS's view of the running transaction (`TxProcessor`).
#[derive(Clone, Debug, Default)]
pub struct ArbEvmExt {
    /// The ArbOS version now (an upgrade at a block's start applies to the rest of it).
    pub arbos_version: u64,
    /// The block's L2 base fee and its poster (the sequencer, or another for delayed messages).
    pub poster_fee: U256,
    pub poster_gas: u64,
    pub compute_hold_gas: u64,
    pub top_tx_type: Option<u8>,
    pub current_retryable: Option<B256>,
    pub current_refund_to: Option<Address>,
    /// L1 data units each transaction of the block used, for its receipt (`gasUsedForL1` is
    /// their gas equivalent).
    pub gas_used_for_l1: u64,
    /// The native balance movements the transaction's ArbOS work made outside EVM frames (fees,
    /// mints, escrow, refunds), for the indexer.
    pub moves: Vec<crate::arbos::Move>,
    /// Accounts ArbOS left empty in the transaction (EIP-161 deletes them as it ends).
    pub left_empty: Vec<Address>,
    /// Accounts deleted by an earlier transaction of the block (kept across its transactions;
    /// see [`crate::evm::host`]).
    pub deleted_in_block: std::collections::HashSet<Address>,
    /// Stylus's page counters for the transaction: pages open in its running programs, and the most
    /// ever open.
    pub stylus_open_pages: u16,
    pub stylus_ever_pages: u16,
    /// The block's recently run programs (ArbOS 60 on), kept across its transactions.
    pub recent_programs: crate::stylus::RecentPrograms,
    /// The transaction's gas by resource kind, recorded from ArbOS 60 (`crate::multigas`).
    pub multigas: crate::multigas::Recorder,
    /// The last transaction's whole record (ArbOS 60 on), as the geth fork's receipts carry it
    /// (`multiGasUsed`, not part of consensus).
    pub tx_multigas: Option<crate::multigas::MultiGas>,
}

impl ArbEvmExt {
    /// A fresh transaction processor (`NewTxProcessor`).
    pub fn reset_for_tx(&mut self) {
        let arbos_version = self.arbos_version;
        let deleted_in_block = std::mem::take(&mut self.deleted_in_block);
        let recent_programs = std::mem::take(&mut self.recent_programs);
        *self = Self { arbos_version, deleted_in_block, recent_programs, ..Self::default() };
    }
}

/// What each transaction's result carries: its L1 gas, for the receipt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArbTxResultExt {
    pub gas_used_for_l1: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct ArbEvmTypes(());

impl EvmTypesHost for ArbEvmTypes {
    type ConfigSelector = ArbConfigSelector;
    type SpecId = ArbSpecId;
    type Tx = ArbTxEnvelope;
    type EvmExt = ArbEvmExt;
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ArbTxEnvExt;
    type TxResultExt = ArbTxResultExt;
    type BlockEnvExt = ArbBlockExt;
    type Host<'a> = evm2::Evm<'a, Self>;
}

#[derive(Clone, Copy, Debug)]
pub struct ArbConfig<const SPEC: u32>(());

impl<const SPEC: u32> EvmConfig<ArbEvmTypes> for ArbConfig<SPEC> {
    const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(SPEC).unwrap();
    const OPCODE_CONFIG: &'static OpcodeConfig<ArbEvmTypes> = &opcode_config::<SPEC>();
}

const fn opcode_config<const SPEC: u32>() -> OpcodeConfig<ArbEvmTypes> {
    let mut config = OpcodeConfig::<ArbEvmTypes>::base::<ArbConfig<SPEC>>();
    config.set_instruction::<opcodes::arb_number>(evm2::interpreter::op::NUMBER, 2);
    config.set_instruction::<opcodes::arb_blockhash>(evm2::interpreter::op::BLOCKHASH, 20);
    // Cancun's BLOBBASEFEE fails on Arbitrum (the geth fork's `opBlobBaseFee`).
    if SPEC >= SpecId::CANCUN as u32 {
        config.set_instruction::<opcodes::arb_blobbasefee>(evm2::interpreter::op::BLOBBASEFEE, 2);
    }
    config.set_instruction::<opcodes::ArbSelfdestruct>(evm2::interpreter::op::SELFDESTRUCT, 5_000);
    // ArbOS 60's tip switch, read at each GASPRICE (ArbOS 60 runs Osaka's rules).
    if SPEC >= SpecId::OSAKA as u32 {
        config.set_instruction::<opcodes::arb_gasprice>(evm2::interpreter::op::GASPRICE, 2);
        // ArbOS 60's per-resource gas (ArbOS 60 runs Osaka's rules): `resources`.
        use evm2::interpreter::op;
        config.set_instruction::<resources::ArbSload>(op::SLOAD, config.static_gas(op::SLOAD));
        config.set_instruction::<resources::ArbSstore>(op::SSTORE, config.static_gas(op::SSTORE));
        config.set_instruction::<resources::ArbBalance>(op::BALANCE, config.static_gas(op::BALANCE));
        config.set_instruction::<resources::ArbExtcodesize>(op::EXTCODESIZE, config.static_gas(op::EXTCODESIZE));
        config.set_instruction::<resources::ArbExtcodehash>(op::EXTCODEHASH, config.static_gas(op::EXTCODEHASH));
        config.set_instruction::<resources::ArbExtcodecopy>(op::EXTCODECOPY, config.static_gas(op::EXTCODECOPY));
        config.set_instruction::<resources::ArbLog<0>>(op::LOG0, config.static_gas(op::LOG0));
        config.set_instruction::<resources::ArbLog<1>>(op::LOG1, config.static_gas(op::LOG1));
        config.set_instruction::<resources::ArbLog<2>>(op::LOG2, config.static_gas(op::LOG2));
        config.set_instruction::<resources::ArbLog<3>>(op::LOG3, config.static_gas(op::LOG3));
        config.set_instruction::<resources::ArbLog<4>>(op::LOG4, config.static_gas(op::LOG4));
        config.set_instruction::<resources::ArbCall>(op::CALL, config.static_gas(op::CALL));
        config.set_instruction::<resources::ArbCallcode>(op::CALLCODE, config.static_gas(op::CALLCODE));
        config.set_instruction::<resources::ArbDelegatecall>(op::DELEGATECALL, config.static_gas(op::DELEGATECALL));
        config.set_instruction::<resources::ArbStaticcall>(op::STATICCALL, config.static_gas(op::STATICCALL));
        config.set_instruction::<resources::ArbCreate<false>>(op::CREATE, config.static_gas(op::CREATE));
        config.set_instruction::<resources::ArbCreate<true>>(op::CREATE2, config.static_gas(op::CREATE2));
    }
    config
}

#[derive(Clone, Copy, Debug)]
pub struct ArbConfigSelector(());

macro_rules! arbitrum_execution_config {
    ([$spec_id:ident] $($spec:ident $name:ident,)*) => {
        match $spec_id {
            $(SpecId::$spec => ExecutionConfig::for_config::<ArbConfig<{ SpecId::$spec as u32 }>>(),)*
            spec => unreachable!("evm2 lists every spec in `for_each_spec`, not {spec:?}"),
        }
    };
}

impl EvmConfigSelector<ArbEvmTypes> for ArbConfigSelector {
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = ArbConfig<BASE_SPEC_ID>;

    fn execution_config(spec_id: ArbSpecId) -> ExecutionConfig<ArbEvmTypes> {
        let spec = spec_id.eth;
        evm2::for_each_spec!([spec] arbitrum_execution_config)
    }
}

/// NUMBER and BLOCKHASH as the geth fork has them: the L1 block number ArbOS keeps (one past the
/// latest it recorded) and the hashes in its ring.
#[allow(unsafe_code)]
pub mod opcodes {
    use alloy_primitives::U256;
    use evm2::interpreter::Host;
    use evm2_macros::instruction;

    use super::ArbEvmTypes;
    use crate::arbos::{ARBOS_STATE, Space};

    /// SELFDESTRUCT, which from ArbOS 30 reverts when the acting account's code is a Stylus
    /// program (the geth fork's `opSelfdestruct6780`; a program delegate-calling EVM code that
    /// self-destructs): its gas is charged as for a self-destruct, then the frame reverts.
    pub struct ArbSelfdestruct;

    impl evm2::interpreter::private::Instruction<ArbEvmTypes> for ArbSelfdestruct {
        const FLAGS: evm2::interpreter::private::InstructionFlags = <evm2::interpreter::instructions::selfdestruct<
            ArbEvmTypes,
        > as evm2::interpreter::private::Instruction<ArbEvmTypes>>::FLAGS;

        fn execute(
            pc: &mut evm2::interpreter::Pc,
            mut stack: evm2::interpreter::StackMut<'_>,
            state: &mut evm2::interpreter::InterpreterState<'_, '_, ArbEvmTypes>,
        ) -> evm2::interpreter::Result {
            use evm2::interpreter::InstrStop;
            // ArbOS 60's per-resource gas, as the fork charges it before either outcome.
            super::resources::selfdestruct_parts(state, &stack)?;
            let arbos = state.host().ext().arbos_version;
            if arbos >= 30 {
                let acting = state.message().destination;
                let code = crate::arbos::Host::code(state.host(), acting)
                    .map_err(|e| state.fail(evm2::ExecutionError::Fatal(evm2::AnyError::new(e))))?;
                if super::is_stylus_component(&code, arbos) {
                    if state.is_static() {
                        return Err(InstrStop::StateChangeDuringStaticCall);
                    }
                    let [target] = stack.popn::<1>()?;
                    let target = alloy_primitives::Address::from_word(alloy_primitives::B256::from(target));
                    let beneficiary = state.host().load_account(&target, false, false).map_err(|e| state.fail(e))?;
                    let balance = state.host().load_account(&acting, false, false).map_err(|e| state.fail(e))?.balance;
                    let topup = !balance.is_zero() && beneficiary.is_empty;
                    let cost = state.gas_params().selfdestruct_cost(topup, beneficiary.is_cold);
                    // SAFETY: only the gas is used from here.
                    let (gas, _) = unsafe { evm2::interpreter::private::split_gas_state(state) };
                    gas.spend(cost)?;
                    return Err(InstrStop::Revert);
                }
            }
            <evm2::interpreter::instructions::selfdestruct<ArbEvmTypes> as evm2::interpreter::private::Instruction<
                ArbEvmTypes,
            >>::execute(pc, stack, state)
        }
    }

    /// BLOBBASEFEE: "not supported on Arbitrum", a halt.
    #[instruction(EvmTypes = ArbEvmTypes)]
    pub(super) fn arb_blobbasefee(cx: _) -> Result {
        let _ = &cx;
        Err(evm2::interpreter::InstrStop::NotActivated)
    }

    #[instruction(EvmTypes = ArbEvmTypes)]
    pub(super) fn arb_number(cx: _) -> out {
        *out = U256::from(cx.state.host().tx_env().ext.l1_block_number);
    }

    /// GASPRICE: from ArbOS 60 the price paid when the block collects tips, read afresh each time;
    /// the base fee otherwise.
    #[instruction(EvmTypes = ArbEvmTypes)]
    pub(super) fn arb_gasprice(cx: _) -> Result<out> {
        let host = cx.state.host();
        let mut price = host.tx_env().gas_price;
        if host.ext().arbos_version >= 60 && host.block().beneficiary == crate::arbos::pricing::BATCH_POSTER_ADDRESS {
            let slot = Space::root().offset(11);
            let key = U256::from_be_bytes(slot.0);
            let on =
                host.state_mut().storage_slot_untracked(&ARBOS_STATE, &key).map_err(|error| cx.state.fail(error))?;
            let host = cx.state.host();
            price = if on.is_zero() { host.block().basefee } else { host.tx_env().ext.effective_gas_price };
        }
        *out = price;
    }

    #[instruction(EvmTypes = ArbEvmTypes)]
    pub(super) fn arb_blockhash(cx: _, [requested]: [Word]) -> Result<out> {
        let upper = cx.state.host().tx_env().ext.l1_block_number;
        let lower = upper.saturating_sub(256);
        let hash = match u64::try_from(*requested) {
            Ok(n) if n >= lower && n < upper => {
                // Read as ArbOS reads it: no access list, no charge.
                let slot = Space::root().sub(&[6]).offset(1 + n % 256);
                let key = U256::from_be_bytes(slot.0);
                cx.state
                    .host()
                    .state_mut()
                    .storage_slot_untracked(&ARBOS_STATE, &key)
                    .map_err(|error| cx.state.fail(error))?
            }
            _ => U256::ZERO,
        };
        *out = hash;
    }
}

/// Ethereum's precompiles at the spec, and ArbOS's. Arbitrum keeps Berlin's Ethereum precompiles
/// before ArbOS 30 (the geth fork's `PrecompiledContractsBeforeArbOS30`): ArbOS 20 runs Cancun's
/// EVM without its point-evaluation precompile (0x0a answers as an empty account at 190,301,731 and
/// as the precompile by 260,000,000).
pub fn precompile_table(spec: ArbSpecId) -> Precompiles<ArbEvmTypes> {
    // Berlin's Ethereum precompiles until ArbOS 30, then Cancun's (the point evaluation at 0x0a)
    // and RIP-7212's P256VERIFY at 0x100 at 3,450 gas, as the geth fork's `p256Verify` before ArbOS
    // 50. Prague's BLS12-381 precompiles aren't Arbitrum's at 40; from 50 the Ethereum set is
    // Osaka's, P256VERIFY at 6,900 gas among them.
    let ethereum = match spec.arbos {
        0..30 => SpecId::BERLIN.min(spec.eth),
        30..50 => SpecId::CANCUN.min(spec.eth),
        _ => spec.eth,
    };
    let mut map: PrecompileMap<ArbEvmTypes> = Precompiles::<ArbEvmTypes>::base(ethereum).as_map().clone();
    if (30..50).contains(&spec.arbos) {
        map.insert(evm2::precompiles::P256VERIFY::<ArbEvmTypes>());
    }
    precompiles::install(&mut map, spec.arbos);
    Precompiles::new(std::borrow::Cow::Owned(map))
}

fn whole(tx: &ArbTxEnvelope) -> Option<&ArbTxEnvelope> {
    Some(tx)
}

/// Every transaction type through ArbOS's state transition.
pub fn tx_registry() -> TxRegistry<ArbEvmTypes, TxResult<ArbEvmTypes>> {
    let mut registry = TxRegistry::new();
    for ty in [0u8, 1, 2, 4, 0x64, 0x65, 0x66, 0x68, 0x69, 0x6a] {
        registry.register(ty, whole, evm2::registry::handler(transition::prepare, transition::execute));
    }
    registry
}

/// Moves `evm` to ArbOS `arbos`'s Ethereum rules, between transactions, when they differ from
/// the ones it runs: an upgrade at a block's start (its start-block transaction) applies to the
/// block's other transactions (Nitro from ArbOS 11 remakes the block's header after it).
pub fn switch_spec(evm: &mut evm2::Evm<'_, ArbEvmTypes>, chain_id: u64, arbos: u64) {
    // The precompiles and Stylus's code prefixes follow the version too, not just Ethereum's rules.
    if evm.block().ext.arbos == arbos {
        return;
    }
    let spec = ArbSpecId::of(arbos);
    let mut block = *evm.block();
    block.ext.arbos = arbos;
    let config = ArbEvmFactory.execution_config(spec, version_of(chain_id, spec));
    evm.set_block_and_execution_config(block, config, spec, tx_registry(), precompile_table(spec));
}

/// Builds Arbitrum EVMs.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArbEvmFactory;

impl EvmFactory for ArbEvmFactory {
    type Types = ArbEvmTypes;
    type SpecId = ArbSpecId;

    /// Only for EVMs built from an Ethereum spec alone (reth's simulations).
    fn spec_id(&self, spec: SpecId) -> ArbSpecId {
        ArbSpecId { eth: spec, arbos: crate::arbos::state::MAX_ARBOS_VERSION }
    }

    fn tx_registry(&self, _spec: ArbSpecId) -> TxRegistry<ArbEvmTypes, TxResult<ArbEvmTypes>> {
        tx_registry()
    }

    fn precompiles(&self, spec: ArbSpecId) -> Precompiles<ArbEvmTypes> {
        precompile_table(spec)
    }

    fn configure_evm(&self, evm: &mut evm2::Evm<'_, ArbEvmTypes>) {
        configure(evm);
    }
}

/// What every Arbitrum EVM gets beyond its tables: Stylus programs' frames run by
/// [`crate::stylus::StylusRunner`].
pub fn configure(evm: &mut evm2::Evm<'_, ArbEvmTypes>) {
    evm.set_interpreter_runner(crate::stylus::StylusRunner);
}
