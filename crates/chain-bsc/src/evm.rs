//! BSC's EVM on evm2 (reth-bsc v0.1.4-hotfix's `evm/` and `node/evm/config.rs`, MIT):
//!
//! - Ethereum's rules by BSC's forks: Istanbul to Plato, London from Hertz, Shanghai from Kepler,
//!   Cancun from Cancun, Prague from Pascal, Osaka from Osaka (`From<BscHardfork> for SpecId`);
//! - `DIFFICULTY`/`PREVRANDAO` read the header's difficulty (Parlia never merged);
//! - a transaction's fees all go to the system address (the base fee isn't burned, and from Cancun
//!   the blob fee goes there too), distributed to the validator after the block's transactions;
//! - a system transaction (the validator calling a system contract for nothing) runs with no
//!   intrinsic gas, no refund and no fee, past the block gas limit and EIP-7825's cap;
//! - BSC's precompiles beside Ethereum's, by fork ([`crate::precompiles`]).

use std::borrow::Cow;

use alloy_consensus::{TxEip1559, TxEip2930, TxLegacy};
use alloy_eips::eip4844::DATA_GAS_PER_BLOB;
use alloy_primitives::{Address, Bytes, TxKind, U256};
use evm2::env::TxEnvExt;
use evm2::ethereum::{
    PreparedTx, TxEnvelope, execute_initial_frame, finalize_gas, prepare_initial_frame, validate_sender_and_bump_nonce,
    warm_base_accounts,
};
use evm2::evm::handler::{GasSettlement, TxHandlerHooks};
use evm2::interpreter::GasTracker;
use evm2::precompiles::{P256VERIFY, PrecompileMap, Precompiles};
use evm2::registry::{HandlerResult, TxRegistry, TxRequest, handler};
use evm2::{EvmConfig, EvmConfigSelector, EvmFeatures, EvmTypesHost, ExecutionConfig, OpcodeConfig, SpecId, TxResult, Version};
use reth_evm_ethereum::EvmFactory;

use crate::chainspec::{Activation, BscChain, BscFork};
use crate::system_contracts::{SYSTEM_ADDRESS, is_system_transaction};

/// The BSC rules a block runs under: its latest fork (`revm_spec_by_timestamp_and_block_number`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BscSpec(pub Option<BscFork>);

impl BscSpec {
    /// The rules of block `number` at `timestamp`.
    pub fn at(chain: &BscChain, number: u64, timestamp: u64) -> Self {
        use BscFork::*;
        let on = |fork| chain.is_active(fork, number, timestamp);
        for fork in [
            Jenner, Pasteur, Mendel, Osaka, Fermi, Maxwell, Lorentz, Pascal, Bohr, HaberFix, Haber, Cancun, FeynmanFix,
            Feynman, Kepler, HertzFix, Hertz, Plato, Luban, Planck,
        ] {
            if on(fork) {
                return Self(Some(fork));
            }
        }
        // Gibbs, Moran and Nano came in different orders on mainnet and Chapel: the latest active
        // by its activation block.
        let block = |fork| match chain.activation(fork) {
            Some(Activation::Block(b)) => b,
            _ => 0,
        };
        let mut forks = [Gibbs, Moran, Nano];
        forks.sort_by_key(|f| std::cmp::Reverse(block(*f)));
        for fork in forks.into_iter().chain([Euler, Bruno, MirrorSync, Niels, Ramanujan]) {
            if on(fork) {
                return Self(Some(fork));
            }
        }
        Self(None)
    }

    /// Ethereum's spec under it.
    pub fn eth(self) -> SpecId {
        use BscFork::*;
        match self.0 {
            None | Some(Ramanujan | Niels | MirrorSync | Bruno | Euler | Gibbs | Nano | Moran | Planck | Luban | Plato) => {
                SpecId::ISTANBUL
            }
            Some(Berlin | London | Hertz | HertzFix) => SpecId::LONDON,
            Some(Shanghai | Kepler | Feynman | FeynmanFix) => SpecId::SHANGHAI,
            Some(Cancun | Haber | Tycho | HaberFix | Bohr) => SpecId::CANCUN,
            Some(Prague | Pascal | Lorentz | Maxwell | Fermi) => SpecId::PRAGUE,
            Some(Osaka | Mendel | Pasteur | Jenner) => SpecId::OSAKA,
        }
    }

    fn at_least(self, fork: BscFork) -> bool {
        self.0.is_some_and(|f| f >= fork)
    }
}

impl From<BscSpec> for SpecId {
    fn from(spec: BscSpec) -> Self {
        spec.eth()
    }
}

/// The EVM version of a block: Ethereum's for its spec, on the chain's id.
pub fn version_at(chain: &BscChain, number: u64, timestamp: u64) -> Version {
    let mut version = Version::new(BscSpec::at(chain, number, timestamp).eth());
    version.chain_id = chain.chain_id;
    version
}

/// BSC's EVM types: Ethereum's transactions and environment over BSC's rules.
#[derive(Clone, Copy, Debug)]
pub struct BscEvmTypes(());

impl EvmTypesHost for BscEvmTypes {
    type ConfigSelector = BscConfigSelector;
    type SpecId = BscSpec;
    type Tx = TxEnvelope;
    type EvmExt = ();
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = ();
    type BlockEnvExt = BscBlockExt;
    type Host<'a> = evm2::Evm<'a, Self>;
}

/// What a BSC block's environment carries beyond Ethereum's: its time's milliseconds (from
/// Lorentz, in the mix digest), which `0x70` reads (BEP-706).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BscBlockExt {
    pub milli_remainder: u64,
}

/// Ethereum's instruction tables for `SPEC`.
#[derive(Clone, Copy, Debug)]
pub struct BscConfig<const SPEC: u32, const TABLE: u32>(());

impl<const SPEC: u32, const TABLE: u32> EvmConfig<BscEvmTypes> for BscConfig<SPEC, TABLE> {
    const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(SPEC).unwrap();
    const OPCODE_CONFIG: &'static OpcodeConfig<BscEvmTypes> = &OpcodeConfig::<BscEvmTypes>::base::<Self>();
}

#[derive(Clone, Copy, Debug)]
pub struct BscConfigSelector(());

macro_rules! ethereum_execution_config {
    ([$spec_id:ident] $($spec:ident $name:ident,)*) => {
        match $spec_id {
            $(SpecId::$spec => ExecutionConfig::for_config::<BscConfig<{ SpecId::$spec as u32 }, 0>>(),)*
            spec => unreachable!("evm2 lists every spec in `for_each_spec`, not {spec:?}"),
        }
    };
}

impl EvmConfigSelector<BscEvmTypes> for BscConfigSelector {
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = BscConfig<BASE_SPEC_ID, CUSTOM_SPEC_ID>;

    fn execution_config(spec_id: BscSpec) -> ExecutionConfig<BscEvmTypes> {
        let spec = spec_id.eth();
        evm2::for_each_spec!([spec] ethereum_execution_config)
    }
}

/// BSC's precompiles for `spec`: Ethereum's for its spec, BSC's by fork
/// (`traced_precompiles_for_spec`).
pub fn precompiles(spec: BscSpec) -> Precompiles<BscEvmTypes> {
    use BscFork::*;
    use crate::precompiles as bsc;
    let mut map: PrecompileMap<BscEvmTypes> = Precompiles::<BscEvmTypes>::base(spec.eth()).as_map().clone();
    // Tendermint headers (0x64) and IAVL proofs (0x65), as each fork has them.
    map.insert(bsc::TENDERMINT_HEADER());
    map.insert(match spec.0 {
        Some(f) if f >= Pasteur => bsc::IAVL_DEPRECATED(),
        Some(f) if f >= Plato => bsc::IAVL_PLATO(),
        Some(f) if f >= Planck => bsc::IAVL_PLANCK(),
        Some(Moran | Gibbs) => bsc::IAVL_MORAN(),
        Some(Nano) => bsc::IAVL_NANO(),
        _ => bsc::IAVL(),
    });
    if spec.0 == Some(Nano) {
        map.insert(bsc::TENDERMINT_HEADER_NANO());
    }
    if spec.at_least(Pasteur) {
        map.insert(bsc::TENDERMINT_HEADER_DEPRECATED());
    }
    if spec.at_least(Luban) {
        map.insert(bsc::BLS_SIGNATURE_VERIFY());
        map.insert(match spec.0 {
            Some(f) if f >= Pasteur => bsc::COMETBFT_PASTEUR(),
            Some(f) if f >= Hertz => bsc::COMETBFT_HERTZ(),
            _ => bsc::COMETBFT_BEFORE_HERTZ(),
        });
    }
    if spec.at_least(Feynman) {
        map.insert(if spec.at_least(Jenner) { bsc::DOUBLE_SIGN_JENNER() } else { bsc::DOUBLE_SIGN() });
        map.insert(bsc::TM_SECP256K1_RECOVER());
    }
    // RIP-7212's P-256 from Haber, before Ethereum's Osaka has it (Osaka's own pricing from
    // Mendel comes with the Osaka spec).
    if spec.at_least(Haber) && !spec.eth().enables(SpecId::OSAKA) {
        map.insert(P256VERIFY());
    }
    // BEP-706's millisecond time.
    if spec.at_least(Jenner) {
        map.insert(bsc::milli_timestamp_precompile());
    }
    Precompiles::new(Cow::Owned(map))
}

/// User transactions' hooks: their fees to the system address.
#[derive(Clone, Copy, Debug, Default)]
pub struct BscHooks;

impl TxHandlerHooks<BscEvmTypes> for BscHooks {
    fn settle_transaction(
        host: &mut evm2::Evm<'_, BscEvmTypes>,
        envelope: &TxEnvelope,
        gas: GasSettlement<BscEvmTypes>,
    ) -> HandlerResult<TxResult<BscEvmTypes>> {
        let (caller, gas_price, gas_limit) = (gas.caller, gas.gas_price, gas.gas_limit);
        let result = finalize_gas(host, gas)?;
        if host.feature(EvmFeatures::FEE_CHARGE) {
            let used = result.tx_gas_used();
            let refund = U256::from(gas_limit.saturating_sub(used)) * gas_price;
            host.state_mut().account(&caller)?.add_balance(refund);
            // The whole fee, base fee included (BSC burns none), and from Cancun the blob fee.
            let mut fee = U256::from(used) * gas_price;
            if let Some(blob) = envelope.as_eip4844() {
                let blobs = blob.tx().blob_versioned_hashes.len() as u64;
                fee += U256::from(DATA_GAS_PER_BLOB * blobs) * host.block().blob_basefee;
            }
            host.state_mut().account(&SYSTEM_ADDRESS)?.add_balance(fee);
        }
        Ok(result)
    }
}

/// A transaction of one of the types a system transaction can be: the validator's free call to a
/// system contract, or a user's.
enum Prepared {
    System,
    User(PreparedTx),
}

/// Whether the transaction (from `caller` to `to` at `price`) is a system transaction in this block.
fn system(host: &evm2::Evm<'_, BscEvmTypes>, caller: Address, to: TxKind, price: u128) -> bool {
    is_system_transaction(caller, host.block().beneficiary, to.to().copied(), price)
}

/// A system transaction (bsc's `applyTransaction` for Parlia's): the nonce checked and bumped,
/// then the call with all its gas, no intrinsic gas, no refund and no fee.
fn execute_system(
    host: &mut evm2::Evm<'_, BscEvmTypes>,
    caller: Address,
    nonce: u64,
    to: TxKind,
    input: &Bytes,
    value: U256,
    gas_limit: u64,
) -> HandlerResult<TxResult<BscEvmTypes>> {
    let sender_nonce = validate_sender_and_bump_nonce(host, caller, nonce, value)?;
    warm_base_accounts(host, to);
    *host.tx_env_mut() =
        TxEnvExt { origin: caller, gas_price: U256::ZERO, chain_id: U256::from(host.version().chain_id), ..TxEnvExt::default() };
    let mut tx_gas = GasTracker::new_with_execution_gas_and_reservoir(gas_limit, 0);
    let frame = prepare_initial_frame(host, caller, sender_nonce, to, input, value, &mut tx_gas)?;
    let result = execute_initial_frame(host, frame, &mut tx_gas, gas_limit, 0)?;
    let mut result = finalize_gas(
        host,
        GasSettlement { caller, gas_price: U256::ZERO, gas_limit, floor_gas: 0, initial_state_gas: 0, state_refund: 0, result },
    )?;
    // System transactions get no refund.
    result.refunded = 0;
    Ok(result)
}

fn prepare_legacy(req: &mut TxRequest<'_, '_, BscEvmTypes, TxLegacy>) -> HandlerResult<Prepared> {
    let tx = req.tx.inner();
    if system(req.host, req.tx.signer(), tx.to, tx.gas_price) {
        return Ok(Prepared::System);
    }
    Ok(Prepared::User(evm2::ethereum::legacy::prepare_with_hooks::<BscEvmTypes, BscHooks>(req)?))
}

fn execute_legacy(req: TxRequest<'_, '_, BscEvmTypes, TxLegacy>, prepared: Prepared) -> HandlerResult<TxResult<BscEvmTypes>> {
    match prepared {
        Prepared::User(p) => evm2::ethereum::legacy::execute_prepared::<BscEvmTypes, BscHooks>(req, p),
        Prepared::System => {
            let (caller, tx) = (req.tx.signer(), req.tx.inner());
            execute_system(req.host, caller, tx.nonce, tx.to, &tx.input, tx.value, tx.gas_limit)
        }
    }
}

fn prepare_eip2930(req: &mut TxRequest<'_, '_, BscEvmTypes, TxEip2930>) -> HandlerResult<Prepared> {
    let tx = req.tx.inner();
    if system(req.host, req.tx.signer(), tx.to, tx.gas_price) {
        return Ok(Prepared::System);
    }
    Ok(Prepared::User(evm2::ethereum::eip2930::prepare_with_hooks::<BscEvmTypes, BscHooks>(req)?))
}

fn execute_eip2930(req: TxRequest<'_, '_, BscEvmTypes, TxEip2930>, prepared: Prepared) -> HandlerResult<TxResult<BscEvmTypes>> {
    match prepared {
        Prepared::User(p) => evm2::ethereum::eip2930::execute_prepared::<BscEvmTypes, BscHooks>(req, p),
        Prepared::System => {
            let (caller, tx) = (req.tx.signer(), req.tx.inner());
            execute_system(req.host, caller, tx.nonce, tx.to, &tx.input, tx.value, tx.gas_limit)
        }
    }
}

fn prepare_eip1559(req: &mut TxRequest<'_, '_, BscEvmTypes, TxEip1559>) -> HandlerResult<Prepared> {
    let tx = req.tx.inner();
    // At BSC's zero base fee the price is the priority fee (capped by the fee cap).
    let price = tx.max_priority_fee_per_gas.min(tx.max_fee_per_gas);
    if system(req.host, req.tx.signer(), tx.to, price) {
        return Ok(Prepared::System);
    }
    Ok(Prepared::User(evm2::ethereum::eip1559::prepare_with_hooks::<BscEvmTypes, BscHooks>(req)?))
}

fn execute_eip1559(req: TxRequest<'_, '_, BscEvmTypes, TxEip1559>, prepared: Prepared) -> HandlerResult<TxResult<BscEvmTypes>> {
    match prepared {
        Prepared::User(p) => evm2::ethereum::eip1559::execute_prepared::<BscEvmTypes, BscHooks>(req, p),
        Prepared::System => {
            let (caller, tx) = (req.tx.signer(), req.tx.inner());
            execute_system(req.host, caller, tx.nonce, tx.to, &tx.input, tx.value, tx.gas_limit)
        }
    }
}

/// Ethereum's transaction types by spec, on [`BscHooks`], with system transactions routed.
pub fn tx_registry(spec: SpecId) -> TxRegistry<BscEvmTypes, TxResult<BscEvmTypes>> {
    use evm2::ethereum::{eip4844, eip7702};
    type T = BscEvmTypes;
    let mut registry =
        TxRegistry::new().with_handler(0, TxEnvelope::as_legacy, handler(prepare_legacy, execute_legacy));
    if spec.enables(SpecId::BERLIN) {
        registry.register(1, TxEnvelope::as_eip2930, handler(prepare_eip2930, execute_eip2930));
    }
    if spec.enables(SpecId::LONDON) {
        registry.register(2, TxEnvelope::as_eip1559, handler(prepare_eip1559, execute_eip1559));
    }
    if spec.enables(SpecId::CANCUN) {
        registry.register(
            3,
            TxEnvelope::as_eip4844,
            handler(eip4844::prepare_with_hooks::<T, BscHooks>, eip4844::execute_prepared::<T, BscHooks>),
        );
    }
    if spec.enables(SpecId::PRAGUE) {
        registry.register(
            4,
            TxEnvelope::as_eip7702,
            handler(eip7702::prepare_with_hooks::<T, BscHooks>, eip7702::execute_prepared::<T, BscHooks>),
        );
    }
    registry
}

/// Builds BSC EVMs.
#[derive(Clone, Copy, Debug, Default)]
pub struct BscEvmFactory;

impl EvmFactory for BscEvmFactory {
    type Types = BscEvmTypes;
    type SpecId = BscSpec;

    /// Only for EVMs built from an Ethereum spec alone (reth's simulations): the latest BSC fork on
    /// that spec. Blocks get theirs from their number and time ([`BscSpec::at`]).
    fn spec_id(&self, spec: SpecId) -> BscSpec {
        let fork = if spec.enables(SpecId::OSAKA) {
            BscFork::Jenner
        } else if spec.enables(SpecId::PRAGUE) {
            BscFork::Fermi
        } else if spec.enables(SpecId::CANCUN) {
            BscFork::Bohr
        } else if spec.enables(SpecId::SHANGHAI) {
            BscFork::FeynmanFix
        } else if spec.enables(SpecId::LONDON) {
            BscFork::HertzFix
        } else {
            BscFork::Plato
        };
        BscSpec(Some(fork))
    }

    fn tx_registry(&self, spec: BscSpec) -> TxRegistry<BscEvmTypes, TxResult<BscEvmTypes>> {
        tx_registry(spec.eth())
    }

    fn precompiles(&self, spec: BscSpec) -> Precompiles<BscEvmTypes> {
        precompiles(spec)
    }

    /// From Jenner, CAS20's precompiles (BEP-702) at the addresses its factory creates, routed by
    /// prefix around the fixed table.
    fn configure_evm(&self, evm: &mut evm2::Evm<'_, BscEvmTypes>) {
        let spec = evm.config_spec_id();
        if spec.at_least(BscFork::Jenner) {
            evm.set_precompiles(crate::precompiles::BscPrecompiles::new(precompiles(spec), true));
        }
    }
}
