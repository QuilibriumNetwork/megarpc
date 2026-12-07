//! Polygon's EVM on evm2: Ethereum's, with Bor's changes by fork (`core/vm` of Bor v2.11.2,
//! LGPL-3.0):
//!
//! - `DIFFICULTY` always reads the header's difficulty: Bor disabled `PREVRANDAO`, and Polygon
//!   never merged, so the block environment carries the difficulty as the randomness;
//! - from Cancun, no `BLOBHASH` or `BLOBBASEFEE` (Bor's tables leave them out), and Bor's
//!   precompile sets: no KZG point evaluation, and P-256 verification
//!   (RIP-7212) at `0x100`; Madhugiri takes Osaka's modexp, adds KZG back and drops P-256,
//!   MadhugiriPro restores P-256, Lisovo takes EIP-7951's P-256 pricing, LisovoPro drops KZG
//!   again, and Chicago reprices bn254, blake2f and BLS12-381 (PIP-88);
//! - from Ahmedabad, contracts up to 32 KiB (initcode stays at 48 KiB);
//! - from Madhugiri, transactions capped at 2^25 gas (Bor's EIP-7825);
//! - from Lisovo, `CLZ` (EIP-7939) on Prague's instruction table;
//! - from Chicago, PIP-88's cold storage prices: SLOAD 5,460 gas cold, SSTORE's cold surcharge
//!   2,940, and the refunds that follow from them.
//!
//! Bor's value-transfer logs are [`crate::logs`]'s.

use std::borrow::Cow;

use evm2::interpreter::{gas, instructions, op};
use evm2::precompiles::{
    BLAKE2F, BLS12_381_G1_ADD, BLS12_381_G1_MSM, BLS12_381_G2_ADD, BLS12_381_G2_MSM, BLS12_381_MAP_FP_TO_G1,
    BLS12_381_MAP_FP2_TO_G2, BLS12_381_PAIRING, MODEXP_OSAKA, P256VERIFY, P256VERIFY_OSAKA, PrecompileId,
    PrecompileMap, PrecompileResult, Precompiles, blake2, bls12_381, bn254,
};
use evm2::registry::TxRegistry;
use evm2::utils::u64_to_address;
use evm2::version::GasId;
use evm2::{EvmConfig, EvmConfigSelector, EvmTypesHost, ExecutionConfig, OpcodeConfig, SpecId, TxResult, Version};
use reth_chainspec::EthereumHardfork;
use reth_evm_ethereum::EvmFactory;

use crate::chainspec::{BorFork, PolygonChain};

/// Polygon's EVM rules: Ethereum's spec of the block, or Bor's EVM forks after Prague (each on
/// Prague's rules).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PolygonSpecId {
    /// Ethereum's rules of this spec, with Bor's precompiles from Cancun.
    Ethereum(SpecId),
    Madhugiri,
    MadhugiriPro,
    Lisovo,
    LisovoPro,
    Chicago,
}

impl From<PolygonSpecId> for SpecId {
    fn from(spec: PolygonSpecId) -> Self {
        match spec {
            PolygonSpecId::Ethereum(spec) => spec,
            _ => SpecId::PRAGUE,
        }
    }
}

impl PolygonSpecId {
    /// The rules of `block`.
    pub fn at(chain: &PolygonChain, block: u64) -> Self {
        use BorFork::*;
        for (fork, spec) in [
            (Chicago, Self::Chicago),
            (LisovoPro, Self::LisovoPro),
            (Lisovo, Self::Lisovo),
            (MadhugiriPro, Self::MadhugiriPro),
            (Madhugiri, Self::Madhugiri),
        ] {
            if chain.is_active(fork, block) {
                return spec;
            }
        }
        Self::Ethereum(ethereum_spec(chain, block))
    }
}

/// Ethereum's spec at `block` of a Polygon chain (whose Ethereum forks are all by block; Paris
/// never happened, and nothing reads it: Bor's instruction tables keep `DIFFICULTY`).
pub fn ethereum_spec(chain: &PolygonChain, block: u64) -> SpecId {
    use EthereumHardfork::*;
    for (fork, spec) in [
        (Prague, SpecId::PRAGUE),
        (Cancun, SpecId::CANCUN),
        (Shanghai, SpecId::SHANGHAI),
        (London, SpecId::LONDON),
        (Berlin, SpecId::BERLIN),
        // evm2 folds Muir Glacier into Istanbul and Constantinople into Petersburg; Polygon ran
        // each pair from the same block.
        (Istanbul, SpecId::ISTANBUL),
        (Petersburg, SpecId::PETERSBURG),
        (Byzantium, SpecId::BYZANTIUM),
        (SpuriousDragon, SpecId::SPURIOUS_DRAGON),
        (Tangerine, SpecId::TANGERINE),
        (Homestead, SpecId::HOMESTEAD),
    ] {
        if chain.is_eth_active(fork, block) {
            return spec;
        }
    }
    SpecId::FRONTIER
}

/// Bor's transaction gas cap from Madhugiri (`params.MaxTxGas`).
pub const MAX_TX_GAS: u64 = 1 << 25;

/// Bor's contract size limit from Ahmedabad (`params.MaxCodeSizePostAhmedabad`).
pub const MAX_CODE_SIZE_AHMEDABAD: usize = 32_768;

/// PIP-88's cold SLOAD (`params.ColdSloadCostPIP88`).
pub const COLD_SLOAD_PIP88: u64 = 5_460;
/// PIP-88's cold SSTORE surcharge (`params.ColdSstoreCostPIP88`).
pub const COLD_SSTORE_PIP88: u64 = 2_940;

const WARM_STORAGE_READ: u64 = 100;
const SSTORE_RESET: u64 = 5_000;
const ACCESS_LIST_STORAGE_KEY: u64 = 1_900;

/// The EVM version of `block`: Ethereum's for its spec and the chain, with Bor's code size limit,
/// transaction gas cap and PIP-88 storage prices by fork.
pub fn version_at(chain: &PolygonChain, block: u64) -> Version {
    let spec = PolygonSpecId::at(chain, block);
    let mut version = Version::new(spec.into());
    version.chain_id = chain.chain_id;
    if chain.is_active(BorFork::Ahmedabad, block) {
        version.max_code_size = MAX_CODE_SIZE_AHMEDABAD;
    }
    if chain.is_active(BorFork::Madhugiri, block) {
        version.tx_gas_limit_cap = MAX_TX_GAS;
    }
    if chain.is_active(BorFork::Chicago, block) {
        // SSTORE as Bor's `makeGasSStoreFuncPIP88` prices it, on evm2's net metering: the cold
        // surcharge on top of the warm read, a reset's remaining cost, and refunds derived from
        // the same constants (EIP-3529's clearing refund recomputed with the new surcharge).
        const RESET: u32 = (SSTORE_RESET - COLD_SSTORE_PIP88) as u32;
        let params = &mut version.gas_params;
        params[GasId::ColdStorageCost] = COLD_SSTORE_PIP88 as u32;
        params[GasId::ColdStorageAdditionalCost] = (COLD_SSTORE_PIP88 - WARM_STORAGE_READ) as u32;
        params[GasId::SstoreResetWithoutColdLoadCost] = RESET - WARM_STORAGE_READ as u32;
        params[GasId::SstoreResetRefund] = RESET - WARM_STORAGE_READ as u32;
        params[GasId::SstoreClearingSlotRefund] = RESET + ACCESS_LIST_STORAGE_KEY as u32;
    }
    version
}

/// Polygon's EVM types: Ethereum's transactions and environment over Bor's rules.
#[derive(Clone, Copy, Debug)]
pub struct PolygonEvmTypes(());

impl EvmTypesHost for PolygonEvmTypes {
    type ConfigSelector = PolygonConfigSelector;
    type SpecId = PolygonSpecId;
    type Tx = evm2::ethereum::TxEnvelope;
    type EvmExt = ();
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = ();
    type BlockEnvExt = ();
    type Host<'a> = evm2::Evm<'a, Self>;
}

/// The instruction tables: Ethereum's for `SPEC`, with `CLZ` from Lisovo and PIP-88's SLOAD from
/// Chicago (`TABLE`).
#[derive(Clone, Copy, Debug)]
pub struct PolygonConfig<const SPEC: u32, const TABLE: u32>(());

/// Ethereum's table.
const TABLE_ETHEREUM: u32 = u32::MAX;
/// Prague's with `CLZ` (Lisovo, LisovoPro).
const TABLE_LISOVO: u32 = 1;
/// Lisovo's with PIP-88's SLOAD (Chicago).
const TABLE_CHICAGO: u32 = 2;

impl<const SPEC: u32, const TABLE: u32> EvmConfig<PolygonEvmTypes> for PolygonConfig<SPEC, TABLE> {
    const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(SPEC).unwrap();
    const OPCODE_CONFIG: &'static OpcodeConfig<PolygonEvmTypes> = &opcode_config::<SPEC, TABLE>();
}

const fn opcode_config<const SPEC: u32, const TABLE: u32>() -> OpcodeConfig<PolygonEvmTypes> {
    let mut config = OpcodeConfig::<PolygonEvmTypes>::base::<PolygonConfig<SPEC, TABLE>>();
    // Bor's Cancun table leaves EIP-4844's BLOBHASH and EIP-7516's BLOBBASEFEE out (Polygon has
    // no blobs): they halt as undefined opcodes do, taking all the frame's gas.
    if SpecId::try_from_u32(SPEC).unwrap().enables(SpecId::CANCUN) {
        config.set_instruction::<instructions::invalid<PolygonEvmTypes>>(op::BLOBHASH, 0);
        config.set_instruction::<instructions::invalid<PolygonEvmTypes>>(op::BLOBBASEFEE, 0);
    }
    if TABLE == TABLE_LISOVO || TABLE == TABLE_CHICAGO {
        config.set_instruction::<instructions::clz<PolygonEvmTypes>>(op::CLZ, gas::LOW as u16);
    }
    if TABLE == TABLE_CHICAGO {
        config.set_instruction::<sload_pip88>(op::SLOAD, config.static_gas(op::SLOAD));
    }
    config
}

/// Selects [`PolygonConfig`] for each spec.
#[derive(Clone, Copy, Debug)]
pub struct PolygonConfigSelector(());

macro_rules! ethereum_execution_config {
    ([$spec_id:ident] $($spec:ident $name:ident,)*) => {
        match $spec_id {
            $(SpecId::$spec => {
                ExecutionConfig::for_config::<PolygonConfig<{ SpecId::$spec as u32 }, TABLE_ETHEREUM>>()
            })*
            spec => unreachable!("evm2 lists every spec in `for_each_spec`, not {spec:?}"),
        }
    };
}

impl EvmConfigSelector<PolygonEvmTypes> for PolygonConfigSelector {
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = PolygonConfig<BASE_SPEC_ID, CUSTOM_SPEC_ID>;

    fn execution_config(spec_id: PolygonSpecId) -> ExecutionConfig<PolygonEvmTypes> {
        const PRAGUE: u32 = SpecId::PRAGUE as u32;
        match spec_id {
            PolygonSpecId::Ethereum(spec) => evm2::for_each_spec!([spec] ethereum_execution_config),
            PolygonSpecId::Madhugiri | PolygonSpecId::MadhugiriPro => {
                ExecutionConfig::for_config::<PolygonConfig<PRAGUE, TABLE_ETHEREUM>>()
            }
            PolygonSpecId::Lisovo | PolygonSpecId::LisovoPro => {
                ExecutionConfig::for_config::<PolygonConfig<PRAGUE, TABLE_LISOVO>>()
            }
            PolygonSpecId::Chicago => ExecutionConfig::for_config::<PolygonConfig<PRAGUE, TABLE_CHICAGO>>(),
        }
    }
}

/// evm2's `#[instruction]` macro expands to `unsafe` code (splitting the gas counter from the
/// interpreter state); the instruction below only uses each through its own reference.
#[allow(unsafe_code)]
mod pip88 {
    use evm2::EvmFeatures;
    use evm2::interpreter::Host;
    use evm2::utils::WordExt;
    use evm2_macros::instruction;

    use super::{COLD_SLOAD_PIP88, PolygonEvmTypes, WARM_STORAGE_READ};

    /// SLOAD as PIP-88 prices it (Bor's `gasSLoadPIP88`): the warm read as static gas, and the
    /// rest of the 5,460 a cold slot costs. evm2's SLOAD reads that surcharge from the gas
    /// parameter SSTORE shares, which PIP-88 prices differently.
    #[instruction(EvmTypes = PolygonEvmTypes, dynamic_gas)]
    pub(super) fn sload_pip88(cx: _, [key]: [Word]) -> Result<out> {
        const COLD_SURCHARGE: u64 = COLD_SLOAD_PIP88 - WARM_STORAGE_READ;
        let skip_cold_load = cx.state.feature(EvmFeatures::EIP2929) && cx.gas.remaining() < COLD_SURCHARGE;
        let destination = &cx.state.message().destination;
        let load = cx.state.host().sload(destination, key, skip_cold_load).map_err(|error| cx.state.fail(error))?;
        if load.is_cold {
            cx.gas.spend(COLD_SURCHARGE)?;
        }
        out.write(load.value);
    }
}

use pip88::sload_pip88;

/// Bor's precompiles for `spec` (`core/vm/contracts.go`'s sets).
pub fn precompiles(spec: PolygonSpecId) -> Precompiles<PolygonEvmTypes> {
    let eth = |spec| Precompiles::<PolygonEvmTypes>::base(spec).as_map().clone();
    let kzg = u64_to_address(0x0a);
    let map: PrecompileMap<PolygonEvmTypes> = match spec {
        PolygonSpecId::Ethereum(spec) if !spec.enables(SpecId::CANCUN) => return Precompiles::base(spec),
        // `PrecompiledContractsCancun` and `…Prague`: Ethereum's without KZG, with RIP-7212.
        PolygonSpecId::Ethereum(spec) => {
            let mut map = eth(spec);
            map.remove(kzg);
            map.insert(P256VERIFY());
            map
        }
        // Osaka's modexp, KZG back, no P-256.
        PolygonSpecId::Madhugiri => {
            let mut map = eth(SpecId::PRAGUE);
            map.insert(MODEXP_OSAKA());
            map
        }
        PolygonSpecId::MadhugiriPro => {
            let mut map = eth(SpecId::PRAGUE);
            map.extend([MODEXP_OSAKA(), P256VERIFY()]);
            map
        }
        PolygonSpecId::Lisovo => {
            let mut map = eth(SpecId::PRAGUE);
            map.extend([MODEXP_OSAKA(), P256VERIFY_OSAKA()]);
            map
        }
        PolygonSpecId::LisovoPro | PolygonSpecId::Chicago => {
            let mut map = eth(SpecId::PRAGUE);
            map.extend([MODEXP_OSAKA(), P256VERIFY_OSAKA()]);
            map.remove(kzg);
            if spec == PolygonSpecId::Chicago {
                map.extend(chicago::precompiles());
            }
            map
        }
    };
    Precompiles::new(Cow::Owned(map))
}

/// PIP-88's repriced precompiles (Chicago). Each charges what PIP-88 adds to Ethereum's price, then
/// runs evm2's implementation (which charges Ethereum's): every failure, out of gas or not, takes
/// all of a precompile call's gas, so the order doesn't show.
mod chicago {
    use evm2::interpreter::GasTracker;

    use super::*;

    const BN254_ADD: u64 = 540;
    const BN254_MUL: u64 = 12_600;
    const BN254_PAIRING_BASE: u64 = 67_500;
    const BN254_PAIRING_PER_POINT: u64 = 51_000;
    /// Gas per blake2f round (`params.GFROUNDPIP88`).
    const BLAKE2F_ROUND: u64 = 22;
    const BLS_G1_ADD: (u64, u64) = (375, 1_050);
    const BLS_G2_ADD: (u64, u64) = (600, 1_620);
    const BLS_G1_MUL: (u64, u64) = (12_000, 73_200);
    const BLS_G2_MUL: (u64, u64) = (22_500, 144_000);
    const BLS_PAIRING_BASE: (u64, u64) = (37_700, 109_330);
    const BLS_PAIRING_PER_PAIR: (u64, u64) = (32_600, 94_540);
    const BLS_MAP_G1: (u64, u64) = (5_500, 15_400);
    const BLS_MAP_G2: (u64, u64) = (23_800, 66_640);
    const G1_MSM_PAIR: usize = 160;
    const G2_MSM_PAIR: usize = 288;
    const PAIRING_PAIR: usize = 384;
    const BLAKE2F_INPUT: usize = 213;

    /// EIP-2537's MSM discounts (Bor's `Bls12381G1MultiExpDiscountTable` and `…G2…`).
    const G1_MSM_DISCOUNTS: [u64; 128] = [
        1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665, 661, 658, 654,
        651, 648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604,
        603, 601, 599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576, 575, 574,
        573, 572, 570, 569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551,
        550, 549, 548, 547, 547, 546, 545, 544, 543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532,
        532, 531, 530, 529, 528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
    ];
    const G2_MSM_DISCOUNTS: [u64; 128] = [
        1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717, 711, 704, 699, 693, 688, 683,
        679, 674, 670, 666, 663, 659, 655, 652, 649, 646, 643, 640, 637, 634, 632, 629, 627, 624, 622, 620, 618, 615,
        613, 611, 609, 607, 606, 604, 602, 600, 598, 597, 595, 593, 592, 590, 589, 587, 586, 584, 583, 582, 580, 579,
        578, 576, 575, 574, 573, 571, 570, 569, 568, 567, 566, 565, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554,
        553, 552, 552, 551, 550, 549, 548, 547, 546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536,
        535, 535, 534, 533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524,
    ];

    /// An MSM's price for `k` pairs at `mul` gas a multiplication (Bor's `RequiredGas`).
    fn msm_gas(k: usize, discounts: &[u64; 128], mul: u64) -> u64 {
        if k == 0 {
            return 0;
        }
        let discount = discounts[(k - 1).min(discounts.len() - 1)];
        (k as u64).saturating_mul(mul).saturating_mul(discount) / 1000
    }

    fn run_with_surcharge(
        input: &[u8],
        gas: &mut GasTracker,
        surcharge: u64,
        run: fn(&[u8], &mut GasTracker) -> PrecompileResult,
    ) -> PrecompileResult {
        gas.spend(surcharge)?;
        run(input, gas)
    }

    fn bn254_add(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        bn254::run_add(input, BN254_ADD, gas)
    }

    fn bn254_mul(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        bn254::run_mul(input, BN254_MUL, gas)
    }

    fn bn254_pairing(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        bn254::run_pair(input, BN254_PAIRING_PER_POINT, BN254_PAIRING_BASE, gas)
    }

    fn blake2f(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        let rounds = match input {
            [a, b, c, d, ..] if input.len() == BLAKE2F_INPUT => u64::from(u32::from_be_bytes([*a, *b, *c, *d])),
            _ => 0,
        };
        run_with_surcharge(input, gas, rounds * (BLAKE2F_ROUND - 1), blake2::run)
    }

    fn g1_add(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        run_with_surcharge(input, gas, BLS_G1_ADD.1 - BLS_G1_ADD.0, bls12_381::g1_add::run)
    }

    fn g2_add(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        run_with_surcharge(input, gas, BLS_G2_ADD.1 - BLS_G2_ADD.0, bls12_381::g2_add::run)
    }

    fn g1_msm(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        let k = input.len() / G1_MSM_PAIR;
        let surcharge = msm_gas(k, &G1_MSM_DISCOUNTS, BLS_G1_MUL.1) - msm_gas(k, &G1_MSM_DISCOUNTS, BLS_G1_MUL.0);
        run_with_surcharge(input, gas, surcharge, bls12_381::g1_msm::run)
    }

    fn g2_msm(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        let k = input.len() / G2_MSM_PAIR;
        let surcharge = msm_gas(k, &G2_MSM_DISCOUNTS, BLS_G2_MUL.1) - msm_gas(k, &G2_MSM_DISCOUNTS, BLS_G2_MUL.0);
        run_with_surcharge(input, gas, surcharge, bls12_381::g2_msm::run)
    }

    fn pairing(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        let k = (input.len() / PAIRING_PAIR) as u64;
        let surcharge = (BLS_PAIRING_BASE.1 - BLS_PAIRING_BASE.0)
            .saturating_add(k.saturating_mul(BLS_PAIRING_PER_PAIR.1 - BLS_PAIRING_PER_PAIR.0));
        run_with_surcharge(input, gas, surcharge, bls12_381::pairing::run)
    }

    fn map_g1(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        run_with_surcharge(input, gas, BLS_MAP_G1.1 - BLS_MAP_G1.0, bls12_381::map_fp_to_g1::run)
    }

    fn map_g2(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        run_with_surcharge(input, gas, BLS_MAP_G2.1 - BLS_MAP_G2.0, bls12_381::map_fp2_to_g2::run)
    }

    const fn at(address: u64) -> alloy_primitives::Address {
        u64_to_address(address)
    }

    evm2::define_precompiles! {
        const BN254_ADD_PIP88 = (at(0x06), PrecompileId::Bn254Add) => bn254_add;
        const BN254_MUL_PIP88 = (at(0x07), PrecompileId::Bn254Mul) => bn254_mul;
        const BN254_PAIRING_PIP88 = (at(0x08), PrecompileId::Bn254Pairing) => bn254_pairing;
        const BLAKE2F_PIP88 = (at(0x09), PrecompileId::Blake2F) => blake2f;
        const G1_ADD_PIP88 = (at(0x0b), PrecompileId::Bls12G1Add) => g1_add;
        const G1_MSM_PIP88 = (at(0x0c), PrecompileId::Bls12G1Msm) => g1_msm;
        const G2_ADD_PIP88 = (at(0x0d), PrecompileId::Bls12G2Add) => g2_add;
        const G2_MSM_PIP88 = (at(0x0e), PrecompileId::Bls12G2Msm) => g2_msm;
        const PAIRING_PIP88 = (at(0x0f), PrecompileId::Bls12Pairing) => pairing;
        const MAP_G1_PIP88 = (at(0x10), PrecompileId::Bls12MapFpToGp1) => map_g1;
        const MAP_G2_PIP88 = (at(0x11), PrecompileId::Bls12MapFp2ToGp2) => map_g2;
    }

    pub(super) fn precompiles() -> [evm2::precompiles::Precompile<PolygonEvmTypes>; 11] {
        // The implementations they wrap, kept here so a rename upstream breaks the build.
        let _ = (BLAKE2F::<PolygonEvmTypes>, BLS12_381_G1_ADD::<PolygonEvmTypes>, BLS12_381_G1_MSM::<PolygonEvmTypes>);
        let _ = (BLS12_381_G2_ADD::<PolygonEvmTypes>, BLS12_381_G2_MSM::<PolygonEvmTypes>);
        let _ = (BLS12_381_PAIRING::<PolygonEvmTypes>, BLS12_381_MAP_FP_TO_G1::<PolygonEvmTypes>);
        let _ = BLS12_381_MAP_FP2_TO_G2::<PolygonEvmTypes>;
        [
            BN254_ADD_PIP88(),
            BN254_MUL_PIP88(),
            BN254_PAIRING_PIP88(),
            BLAKE2F_PIP88(),
            G1_ADD_PIP88(),
            G1_MSM_PIP88(),
            G2_ADD_PIP88(),
            G2_MSM_PIP88(),
            PAIRING_PIP88(),
            MAP_G1_PIP88(),
            MAP_G2_PIP88(),
        ]
    }
}

/// Builds Polygon EVMs: Ethereum's transaction types, Bor's precompiles and tables.
#[derive(Clone, Copy, Debug, Default)]
pub struct PolygonEvmFactory;

impl EvmFactory for PolygonEvmFactory {
    type Types = PolygonEvmTypes;
    type SpecId = PolygonSpecId;

    fn spec_id(&self, spec: SpecId) -> PolygonSpecId {
        PolygonSpecId::Ethereum(spec)
    }

    fn tx_registry(&self, spec: PolygonSpecId) -> TxRegistry<PolygonEvmTypes, TxResult<PolygonEvmTypes>> {
        evm2::ethereum::ethereum_tx_registry(spec.into())
    }

    fn precompiles(&self, spec: PolygonSpecId) -> Precompiles<PolygonEvmTypes> {
        precompiles(spec)
    }
}
