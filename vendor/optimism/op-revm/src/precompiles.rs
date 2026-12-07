//! Contains Optimism specific precompiles.
//!
//! megarpc: ported from revm's precompile sets to evm2's. Each OP fork's set is built exactly as
//! upstream builds it from revm's Ethereum sets, here from evm2's: the same addresses, Ethereum
//! implementations and gas rules, and OP's input-size limits checked before an implementation
//! runs (a limit failure halts the call, consuming its gas, as upstream).

use crate::{OpSpecId, evm::OpEvmTypes};
use alloy_primitives::Address;
use evm2::utils::u64_to_address;
use evm2::{
    SpecId,
    interpreter::GasTracker,
    precompiles::{
        MODEXP_OSAKA, P256VERIFY, P256VERIFY_OSAKA, PrecompileHalt, PrecompileId, PrecompileMap,
        PrecompileResult, Precompiles, bn254,
    },
};
use std::borrow::Cow;

/// The bn254 pairing precompile's address.
const BN254_PAIRING: Address = u64_to_address(0x08);
/// The BLS12-381 G1 MSM precompile's address.
const BLS12_G1_MSM: Address = u64_to_address(0x0c);
/// The BLS12-381 G2 MSM precompile's address.
const BLS12_G2_MSM: Address = u64_to_address(0x0e);
/// The BLS12-381 pairing precompile's address.
const BLS12_PAIRING: Address = u64_to_address(0x0f);

/// Returns the precompile provider of `spec` (upstream's `OpPrecompiles::new_with_spec`).
pub fn op_precompiles(spec: OpSpecId) -> Precompiles<OpEvmTypes> {
    match spec {
        OpSpecId::BEDROCK | OpSpecId::REGOLITH | OpSpecId::CANYON | OpSpecId::ECOTONE => {
            Precompiles::base(spec.into_eth_spec())
        }
        _ => Precompiles::new(Cow::Owned(op_precompile_map(spec))),
    }
}

/// Returns the precompile map of `spec` from Fjord on.
///
/// - Fjord extends the Cancun set with P256 verification (RIP-7212).
/// - Granite restricts the bn254 pairing input size.
/// - Isthmus extends the inherited set with the Prague BLS12-381 precompiles, with OP's input
///   limits on the MSM and pairing ones.
/// - Jovian lowers the bn254 pairing and the BLS12-381 MSM and pairing input limits.
/// - Karst takes Osaka's modexp and P256 verification, and lowers the bn254 pairing limit.
/// - Lagoon lowers the BLS12-381 MSM and pairing input limits.
pub fn op_precompile_map(spec: OpSpecId) -> PrecompileMap<OpEvmTypes> {
    let mut map = Precompiles::<OpEvmTypes>::base(SpecId::CANCUN).as_map().clone();
    if spec.is_enabled_in(OpSpecId::FJORD) {
        // RIP-7212: secp256r1 P256verify
        map.insert(P256VERIFY());
    }
    if spec.is_enabled_in(OpSpecId::GRANITE) {
        map.insert(bn254_pair::GRANITE());
    }
    if spec.is_enabled_in(OpSpecId::ISTHMUS) {
        // Prague bls12 precompiles
        let prague = Precompiles::<OpEvmTypes>::base(SpecId::PRAGUE);
        for address in 0x0b..=0x11 {
            let address = u64_to_address(address);
            map.insert(prague.as_map().get(&address).expect("a Prague BLS12-381 precompile"));
        }
        map.extend([
            bls12_381::ISTHMUS_G1_MSM(),
            bls12_381::ISTHMUS_G2_MSM(),
            bls12_381::ISTHMUS_PAIRING(),
        ]);
    }
    if spec.is_enabled_in(OpSpecId::JOVIAN) {
        map.extend([
            bn254_pair::JOVIAN(),
            bls12_381::JOVIAN_G1_MSM(),
            bls12_381::JOVIAN_G2_MSM(),
            bls12_381::JOVIAN_PAIRING(),
        ]);
    }
    if spec.is_enabled_in(OpSpecId::KARST) {
        map.extend([MODEXP_OSAKA(), P256VERIFY_OSAKA(), bn254_pair::KARST()]);
    }
    if spec.is_enabled_in(OpSpecId::LAGOON) {
        map.extend([
            bls12_381::LAGOON_G1_MSM(),
            bls12_381::LAGOON_G2_MSM(),
            bls12_381::LAGOON_PAIRING(),
        ]);
    }
    map.shrink_to_fit();
    map
}

/// The bn254 pairing precompile's address.
pub const BN254_PAIR_ADDRESS: Address = BN254_PAIRING;

/// Bn254 pair precompile.
pub mod bn254_pair {
    use super::*;

    /// Length of a bn254 pairing input element (a G1 and a G2 point).
    pub const PAIR_ELEMENT_LEN: usize = 192;
    /// Istanbul's per-pair gas.
    const ISTANBUL_PAIR_PER_POINT: u64 = 34_000;
    /// Istanbul's base gas.
    const ISTANBUL_PAIR_BASE: u64 = 45_000;

    /// Max input size for the bn254 pair precompile.
    pub const GRANITE_MAX_INPUT_SIZE: usize = 112687;

    /// Run the bn254 pair precompile with Optimism input limit.
    pub fn run_pair_granite(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        run_pair_limited(input, GRANITE_MAX_INPUT_SIZE, gas)
    }

    /// Max input size for the bn254 pair precompile.
    pub const JOVIAN_MAX_INPUT_SIZE: usize = 81_984;

    /// Run the bn254 pair precompile with Optimism input limit.
    pub fn run_pair_jovian(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        run_pair_limited(input, JOVIAN_MAX_INPUT_SIZE, gas)
    }

    /// Max input size for the bn254 pair precompile after the Karst hardfork.
    pub const KARST_MAX_INPUT_SIZE: usize = 57_600;

    /// Run the bn254 pair precompile with the Karst input size limit.
    pub fn run_pair_karst(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        run_pair_limited(input, KARST_MAX_INPUT_SIZE, gas)
    }

    fn run_pair_limited(input: &[u8], limit: usize, gas: &mut GasTracker) -> PrecompileResult {
        if input.len() > limit {
            return Err(PrecompileHalt::Bn254PairLength.into());
        }
        bn254::run_pair(input, ISTANBUL_PAIR_PER_POINT, ISTANBUL_PAIR_BASE, gas)
    }

    evm2::define_precompiles! {
        /// Bn254 pair precompile with the Granite input limit.
        pub const GRANITE = (BN254_PAIRING, PrecompileId::Bn254Pairing) => run_pair_granite;
        /// Bn254 pair precompile with the Jovian input limit.
        pub const JOVIAN = (BN254_PAIRING, PrecompileId::Bn254Pairing) => run_pair_jovian;
        /// Bn254 pair precompile after the Karst hardfork.
        pub const KARST = (BN254_PAIRING, PrecompileId::Bn254Pairing) => run_pair_karst;
    }
}

/// `Bls12_381` precompile.
pub mod bls12_381 {
    use super::*;
    use evm2::precompiles::bls12_381 as eth;

    /// Max input size for the g1 msm precompile.
    pub const ISTHMUS_G1_MSM_MAX_INPUT_SIZE: usize = 513760;

    /// The maximum input size for the BLS12-381 g1 msm operation after the Jovian Hardfork.
    pub const JOVIAN_G1_MSM_MAX_INPUT_SIZE: usize = 288_960;

    /// Max input size for the g2 msm precompile.
    pub const ISTHMUS_G2_MSM_MAX_INPUT_SIZE: usize = 488448;

    /// Max input size for the g2 msm precompile after the Jovian Hardfork.
    pub const JOVIAN_G2_MSM_MAX_INPUT_SIZE: usize = 278_784;

    /// Max input size for the pairing precompile.
    pub const ISTHMUS_PAIRING_MAX_INPUT_SIZE: usize = 235008;

    /// Max input size for the pairing precompile after the Jovian Hardfork.
    pub const JOVIAN_PAIRING_MAX_INPUT_SIZE: usize = 156_672;

    /// Max input size for the g1 msm precompile after the Lagoon Hardfork: 812 elements of 160
    /// bytes.
    pub const LAGOON_G1_MSM_MAX_INPUT_SIZE: usize = 130_720;

    /// Max input size for the g2 msm precompile after the Lagoon Hardfork: 454 elements of 288
    /// bytes.
    pub const LAGOON_G2_MSM_MAX_INPUT_SIZE: usize = 130_752;

    /// Max input size for the pairing precompile after the Lagoon Hardfork: 340 elements of 384
    /// bytes.
    pub const LAGOON_PAIRING_MAX_INPUT_SIZE: usize = 130_560;

    fn limited(
        input: &[u8],
        limit: usize,
        message: &'static str,
        gas: &mut GasTracker,
        run: fn(&[u8], &mut GasTracker) -> PrecompileResult,
    ) -> PrecompileResult {
        if input.len() > limit {
            return Err(PrecompileHalt::Other(Cow::Borrowed(message)).into());
        }
        run(input, gas)
    }

    /// Run the g1 msm precompile with Optimism input limit.
    pub fn run_g1_msm_isthmus(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        limited(
            input,
            ISTHMUS_G1_MSM_MAX_INPUT_SIZE,
            "G1MSM input length too long for OP Stack input size limitation after the Isthmus Hardfork",
            gas,
            eth::g1_msm::run,
        )
    }

    /// Run the g1 msm precompile with Optimism input limit.
    pub fn run_g1_msm_jovian(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        limited(
            input,
            JOVIAN_G1_MSM_MAX_INPUT_SIZE,
            "G1MSM input length too long for OP Stack input size limitation after the Jovian Hardfork",
            gas,
            eth::g1_msm::run,
        )
    }

    /// Run the g2 msm precompile with Optimism input limit.
    pub fn run_g2_msm_isthmus(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        limited(
            input,
            ISTHMUS_G2_MSM_MAX_INPUT_SIZE,
            "G2MSM input length too long for OP Stack input size limitation",
            gas,
            eth::g2_msm::run,
        )
    }

    /// Run the g2 msm precompile with Optimism input limit after the Jovian Hardfork.
    pub fn run_g2_msm_jovian(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        limited(
            input,
            JOVIAN_G2_MSM_MAX_INPUT_SIZE,
            "G2MSM input length too long for OP Stack input size limitation after the Jovian Hardfork",
            gas,
            eth::g2_msm::run,
        )
    }

    /// Run the pairing precompile with Optimism input limit.
    pub fn run_pair_isthmus(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        limited(
            input,
            ISTHMUS_PAIRING_MAX_INPUT_SIZE,
            "Pairing input length too long for OP Stack input size limitation",
            gas,
            eth::pairing::run,
        )
    }

    /// Run the pairing precompile with Optimism input limit after the Jovian Hardfork.
    pub fn run_pair_jovian(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        limited(
            input,
            JOVIAN_PAIRING_MAX_INPUT_SIZE,
            "Pairing input length too long for OP Stack input size limitation after the Jovian Hardfork",
            gas,
            eth::pairing::run,
        )
    }

    /// Run the g1 msm precompile with Optimism input limit after the Lagoon Hardfork.
    pub fn run_g1_msm_lagoon(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        limited(
            input,
            LAGOON_G1_MSM_MAX_INPUT_SIZE,
            "G1MSM input length too long for OP Stack input size limitation after the Lagoon Hardfork",
            gas,
            eth::g1_msm::run,
        )
    }

    /// Run the g2 msm precompile with Optimism input limit after the Lagoon Hardfork.
    pub fn run_g2_msm_lagoon(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        limited(
            input,
            LAGOON_G2_MSM_MAX_INPUT_SIZE,
            "G2MSM input length too long for OP Stack input size limitation after the Lagoon Hardfork",
            gas,
            eth::g2_msm::run,
        )
    }

    /// Run the pairing precompile with Optimism input limit after the Lagoon Hardfork.
    pub fn run_pair_lagoon(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        limited(
            input,
            LAGOON_PAIRING_MAX_INPUT_SIZE,
            "Pairing input length too long for OP Stack input size limitation after the Lagoon Hardfork",
            gas,
            eth::pairing::run,
        )
    }

    evm2::define_precompiles! {
        /// G1 msm with the Isthmus input limit.
        pub const ISTHMUS_G1_MSM = (BLS12_G1_MSM, PrecompileId::Bls12G1Msm) => run_g1_msm_isthmus;
        /// G2 msm with the Isthmus input limit.
        pub const ISTHMUS_G2_MSM = (BLS12_G2_MSM, PrecompileId::Bls12G2Msm) => run_g2_msm_isthmus;
        /// Pairing with the Isthmus input limit.
        pub const ISTHMUS_PAIRING = (BLS12_PAIRING, PrecompileId::Bls12Pairing) => run_pair_isthmus;
        /// G1 msm with the Jovian input limit.
        pub const JOVIAN_G1_MSM = (BLS12_G1_MSM, PrecompileId::Bls12G1Msm) => run_g1_msm_jovian;
        /// G2 msm with the Jovian input limit.
        pub const JOVIAN_G2_MSM = (BLS12_G2_MSM, PrecompileId::Bls12G2Msm) => run_g2_msm_jovian;
        /// Pairing with the Jovian input limit.
        pub const JOVIAN_PAIRING = (BLS12_PAIRING, PrecompileId::Bls12Pairing) => run_pair_jovian;
        /// G1 msm with the Lagoon input limit.
        pub const LAGOON_G1_MSM = (BLS12_G1_MSM, PrecompileId::Bls12G1Msm) => run_g1_msm_lagoon;
        /// G2 msm with the Lagoon input limit.
        pub const LAGOON_G2_MSM = (BLS12_G2_MSM, PrecompileId::Bls12G2Msm) => run_g2_msm_lagoon;
        /// Pairing with the Lagoon input limit.
        pub const LAGOON_PAIRING = (BLS12_PAIRING, PrecompileId::Bls12Pairing) => run_pair_lagoon;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::hex;
    use evm2::precompiles::MODEXP_BERLIN;
    use std::vec;

    /// Canonical bn256 pairing test vector (EIP-197): two pairs chosen so the
    /// pairing product is the identity — a successful run returns `1` (32 bytes).
    const BN254_PAIR_IDENTITY_INPUT: [u8; 384] = hex!(
        "2cf44499d5d27bb186308b7af7af02ac5bc9eeb6a3d147c186b21fb1b76e18da2c0f001f52110ccfe69108924926e45f0b0c868df0e7bde1fe16d3242dc715f61fb19bb476f6b9e44e2a32234da8212f61cd63919354bc06aef31e3cfaff3ebc22606845ff186793914e03e21df544c34ffe2f2f3504de8a79d9159eca2d98d92bd368e28381e8eccb5fa81fc26cf3f048eea9abfdd85d7ed3ab3698d63e4f902fe02e47887507adf0ff1743cbac6ba291e66f59be6bd763950bb16041a0a85e000000000000000000000000000000000000000000000000000000000000000130644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd451971ff0471b09fa93caaf13cbf443c1aede09cc4328f5a62aad45f40ec133eb4091058a3141822985733cbdddfed0fd8d6c104e9e9eff40bf5abfef9ab163bc72a23af9a5ce2ba2796c1f4e453a370eb0af8c212d9dc9acd8fc02c2e907baea223a8eb0b0996252cb548a4487da97b02422ebc0e834613f954de6c7e0afdc1fc"
    );
    const BN254_PAIR_IDENTITY_OUTPUT: [u8; 32] =
        hex!("0000000000000000000000000000000000000000000000000000000000000001");

    fn gas(limit: u64) -> GasTracker {
        GasTracker::new(limit)
    }

    fn halt(result: PrecompileResult) -> Option<PrecompileHalt> {
        result.err().and_then(|error| error.as_halt().cloned())
    }

    #[test]
    fn test_bn254_pair() {
        let input = hex::decode(
            "\
      1c76476f4def4bb94541d57ebba1193381ffa7aa76ada664dd31c16024c43f59\
      3034dd2920f673e204fee2811c678745fc819b55d3e9d294e45c9b03a76aef41\
      209dd15ebff5d46c4bd888e51a93cf99a7329636c63514396b4a452003a35bf7\
      04bf11ca01483bfa8b34b43561848d28905960114c8ac04049af4b6315a41678\
      2bb8324af6cfc93537a2ad1a445cfd0ca2a71acd7ac41fadbf933c2a51be344d\
      120a2a4cf30c1bf9845f20c6fe39e07ea2cce61f0c9bb048165fe5e4de877550\
      111e129f1cf1097710d41c4ac70fcdfa5ba2023c6ff1cbeac322de49d1b6df7c\
      2032c61a830e3c17286de9462bf242fca2883585b93870a73853face6a6bf411\
      198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2\
      1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed\
      090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b\
      12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
        )
        .unwrap();
        let expected =
            hex::decode("0000000000000000000000000000000000000000000000000000000000000001")
                .unwrap();
        let outcome = bn254_pair::run_pair_granite(&input, &mut gas(260_000)).unwrap();
        assert_eq!(outcome.bytes(), expected.as_slice());

        // Invalid input length
        let input = hex::decode(
            "\
          1111111111111111111111111111111111111111111111111111111111111111\
          1111111111111111111111111111111111111111111111111111111111111111\
          111111111111111111111111111111\
      ",
        )
        .unwrap();
        let res = bn254_pair::run_pair_granite(&input, &mut gas(260_000));
        assert_eq!(halt(res), Some(PrecompileHalt::Bn254PairLength));

        // Valid input length shorter than 112687
        let input = vec![1u8; 586 * bn254_pair::PAIR_ELEMENT_LEN];
        let res = bn254_pair::run_pair_granite(&input, &mut gas(260_000));
        assert_eq!(halt(res), Some(PrecompileHalt::OutOfGas));

        // Input length longer than 112687
        let input = vec![1u8; 587 * bn254_pair::PAIR_ELEMENT_LEN];
        let res = bn254_pair::run_pair_granite(&input, &mut gas(260_000));
        assert_eq!(halt(res), Some(PrecompileHalt::Bn254PairLength));
    }

    #[test]
    fn test_accelerated_bn254_pairing_jovian_and_karst() {
        for run in [bn254_pair::run_pair_jovian, bn254_pair::run_pair_karst] {
            let outcome = run(BN254_PAIR_IDENTITY_INPUT.as_ref(), &mut gas(u64::MAX)).unwrap();
            assert_eq!(outcome.bytes(), BN254_PAIR_IDENTITY_OUTPUT.as_slice());
        }
    }

    #[test]
    fn test_bn254_pairing_bad_input_len_jovian_and_karst() {
        let input = vec![0u8; bn254_pair::JOVIAN_MAX_INPUT_SIZE + 1];
        assert_eq!(
            halt(bn254_pair::run_pair_jovian(&input, &mut gas(u64::MAX))),
            Some(PrecompileHalt::Bn254PairLength)
        );
        let input = vec![0u8; bn254_pair::KARST_MAX_INPUT_SIZE + 1];
        assert!(input.len() < bn254_pair::JOVIAN_MAX_INPUT_SIZE);
        assert_eq!(
            halt(bn254_pair::run_pair_karst(&input, &mut gas(u64::MAX))),
            Some(PrecompileHalt::Bn254PairLength)
        );
    }

    fn sorted_addresses(precompiles: &Precompiles<OpEvmTypes>) -> Vec<Address> {
        let mut addresses: Vec<_> = precompiles.as_map().addresses().collect();
        addresses.sort();
        addresses
    }

    fn run_at(spec: OpSpecId, address: u64) -> usize {
        op_precompiles(spec)
            .as_map()
            .get(&u64_to_address(address))
            .expect("a precompile at the address")
            .run() as usize
    }

    /// The sets each fork resolves to, by address and implementation: the Ethereum sets are
    /// inherited as upstream inherits revm's, and OP's replacements sit at their addresses.
    #[test]
    fn op_sets_match_upstreams_composition() {
        let base = |spec: SpecId| sorted_addresses(&Precompiles::<OpEvmTypes>::base(spec));
        let op = |spec: OpSpecId| sorted_addresses(&op_precompiles(spec));
        let with_p256 = |mut addresses: Vec<Address>| {
            addresses.push(u64_to_address(0x100));
            addresses.sort();
            addresses
        };

        // Bedrock to Ecotone: the Ethereum sets.
        assert_eq!(op(OpSpecId::BEDROCK), base(SpecId::MERGE));
        assert_eq!(op(OpSpecId::CANYON), base(SpecId::SHANGHAI));
        assert_eq!(op(OpSpecId::ECOTONE), base(SpecId::CANCUN));
        // Fjord to Holocene: Cancun plus P256 verification.
        assert_eq!(op(OpSpecId::FJORD), with_p256(base(SpecId::CANCUN)));
        assert_eq!(op(OpSpecId::HOLOCENE), with_p256(base(SpecId::CANCUN)));
        assert_eq!(run_at(OpSpecId::FJORD, 0x100), P256VERIFY::<OpEvmTypes>().run() as usize);
        // Isthmus and Jovian: Prague's addresses plus P256 verification.
        assert_eq!(op(OpSpecId::ISTHMUS), with_p256(base(SpecId::PRAGUE)));
        assert_eq!(op(OpSpecId::JOVIAN), with_p256(base(SpecId::PRAGUE)));
        assert_eq!(run_at(OpSpecId::JOVIAN, 0x05), MODEXP_BERLIN::<OpEvmTypes>().run() as usize);
        // Karst and Lagoon: Osaka's addresses, with Osaka's modexp and P256 verification.
        assert_eq!(op(OpSpecId::KARST), base(SpecId::OSAKA));
        assert_eq!(op(OpSpecId::LAGOON), base(SpecId::OSAKA));
        assert_eq!(run_at(OpSpecId::KARST, 0x100), P256VERIFY_OSAKA::<OpEvmTypes>().run() as usize);
        assert_eq!(run_at(OpSpecId::KARST, 0x05), MODEXP_OSAKA::<OpEvmTypes>().run() as usize);
        // OP's limited replacements.
        let cases = [
            (OpSpecId::GRANITE, 0x08, bn254_pair::GRANITE::<OpEvmTypes>().run() as usize),
            (OpSpecId::ISTHMUS, 0x08, bn254_pair::GRANITE::<OpEvmTypes>().run() as usize),
            (OpSpecId::JOVIAN, 0x08, bn254_pair::JOVIAN::<OpEvmTypes>().run() as usize),
            (OpSpecId::KARST, 0x08, bn254_pair::KARST::<OpEvmTypes>().run() as usize),
            (OpSpecId::ISTHMUS, 0x0c, bls12_381::ISTHMUS_G1_MSM::<OpEvmTypes>().run() as usize),
            (OpSpecId::ISTHMUS, 0x0e, bls12_381::ISTHMUS_G2_MSM::<OpEvmTypes>().run() as usize),
            (OpSpecId::ISTHMUS, 0x0f, bls12_381::ISTHMUS_PAIRING::<OpEvmTypes>().run() as usize),
            (OpSpecId::JOVIAN, 0x0c, bls12_381::JOVIAN_G1_MSM::<OpEvmTypes>().run() as usize),
            (OpSpecId::KARST, 0x0e, bls12_381::JOVIAN_G2_MSM::<OpEvmTypes>().run() as usize),
            (OpSpecId::KARST, 0x0f, bls12_381::JOVIAN_PAIRING::<OpEvmTypes>().run() as usize),
            (OpSpecId::LAGOON, 0x0c, bls12_381::LAGOON_G1_MSM::<OpEvmTypes>().run() as usize),
            (OpSpecId::LAGOON, 0x0e, bls12_381::LAGOON_G2_MSM::<OpEvmTypes>().run() as usize),
            (OpSpecId::LAGOON, 0x0f, bls12_381::LAGOON_PAIRING::<OpEvmTypes>().run() as usize),
        ];
        for (spec, address, expected) in cases {
            assert_eq!(run_at(spec, address), expected, "{spec:?} at {address:#x}");
        }
        // The unlimited BLS12-381 entries come from Prague.
        let prague = Precompiles::<OpEvmTypes>::base(SpecId::PRAGUE);
        for address in [0x0b, 0x0d, 0x10, 0x11] {
            let expected = prague.as_map().get(&u64_to_address(address)).unwrap().run() as usize;
            assert_eq!(run_at(OpSpecId::ISTHMUS, address), expected, "{address:#x}");
        }
    }

    /// Each limit admits its maximum input and halts one byte above it.
    #[test]
    fn test_bls12_381_input_limits() {
        type Run = fn(&[u8], &mut GasTracker) -> PrecompileResult;
        let cases: [(Run, usize); 9] = [
            (bls12_381::run_g1_msm_isthmus, bls12_381::ISTHMUS_G1_MSM_MAX_INPUT_SIZE),
            (bls12_381::run_g1_msm_jovian, bls12_381::JOVIAN_G1_MSM_MAX_INPUT_SIZE),
            (bls12_381::run_g1_msm_lagoon, bls12_381::LAGOON_G1_MSM_MAX_INPUT_SIZE),
            (bls12_381::run_g2_msm_isthmus, bls12_381::ISTHMUS_G2_MSM_MAX_INPUT_SIZE),
            (bls12_381::run_g2_msm_jovian, bls12_381::JOVIAN_G2_MSM_MAX_INPUT_SIZE),
            (bls12_381::run_g2_msm_lagoon, bls12_381::LAGOON_G2_MSM_MAX_INPUT_SIZE),
            (bls12_381::run_pair_isthmus, bls12_381::ISTHMUS_PAIRING_MAX_INPUT_SIZE),
            (bls12_381::run_pair_jovian, bls12_381::JOVIAN_PAIRING_MAX_INPUT_SIZE),
            (bls12_381::run_pair_lagoon, bls12_381::LAGOON_PAIRING_MAX_INPUT_SIZE),
        ];
        for (run, limit) in cases {
            // At the limit the input reaches the implementation, which (with no gas) halts out
            // of gas rather than on OP's length check.
            let at = halt(run(&vec![0u8; limit], &mut gas(0)));
            assert!(!matches!(at, Some(PrecompileHalt::Other(_))), "{limit}: {at:?}");
            let above = halt(run(&vec![0u8; limit + 1], &mut gas(u64::MAX)));
            assert!(matches!(above, Some(PrecompileHalt::Other(_))), "{limit}: {above:?}");
        }
    }
}
