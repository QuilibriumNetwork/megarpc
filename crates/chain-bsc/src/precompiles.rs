//! BSC's own precompiles (reth-bsc v0.1.4-hotfix's `evm/precompiles/`, MIT, ported from revm to
//! evm2; they follow bsc's `core/vm/contracts.go` and `contracts_lightclient.go`):
//!
//! - `0x64` Tendermint header validation and `0x65` IAVL proof validation (the Beacon Chain
//!   bridge's light client, from genesis; their fork variants), and `0x67` CometBFT light block
//!   validation (Greenfield's, from Luban): [`crate::lightclient`];
//! - `0x66` BLS signature verification (Luban);
//! - `0x68` double-sign evidence verification (Feynman; repriced per byte from Jenner);
//! - `0x69` Tendermint secp256k1 signature recovery (Feynman).
//!
//! A precompile's outcomes map onto evm2's as revm's did: running out of gas and a halt take all
//! the call's gas, a revert takes the price charged.

use alloy_primitives::{B256, Bytes, keccak256};
use alloy_rlp::{BufMut, Decodable, EMPTY_STRING_CODE, Encodable, Error as RlpError, Header as RlpHeader, RlpDecodable, RlpEncodable};
use evm2::interpreter::GasTracker;
use evm2::precompiles::{PrecompileError, PrecompileHalt, PrecompileId, PrecompileResult};
use evm2::utils::u64_to_address;
use evm2::evm::precompile::PrecompileOutput;

const fn at(address: u64) -> alloy_primitives::Address {
    u64_to_address(address)
}

const fn id(name: &'static str) -> PrecompileId {
    PrecompileId::Custom(std::borrow::Cow::Borrowed(name))
}

evm2::define_precompiles! {
    pub const TENDERMINT_HEADER = (at(0x64), id("HEADER_VALIDATE")) => tendermint_header;
    pub const TENDERMINT_HEADER_NANO = (at(0x64), id("HEADER_VALIDATE_NANO")) => disabled;
    pub const TENDERMINT_HEADER_DEPRECATED = (at(0x64), id("HEADER_VALIDATE_DEPRECATED")) => deprecated;
    pub const IAVL = (at(0x65), id("IAVL_MERKLE_PROOF_VALIDATE")) => iavl;
    pub const IAVL_NANO = (at(0x65), id("IAVL_MERKLE_PROOF_VALIDATE_NANO")) => disabled;
    pub const IAVL_MORAN = (at(0x65), id("IAVL_MERKLE_PROOF_VALIDATE_MORAN")) => iavl_moran;
    pub const IAVL_PLANCK = (at(0x65), id("IAVL_MERKLE_PROOF_VALIDATE_PLANCK")) => iavl_planck;
    pub const IAVL_PLATO = (at(0x65), id("IAVL_MERKLE_PROOF_VALIDATE_PLATO")) => iavl_plato;
    pub const IAVL_DEPRECATED = (at(0x65), id("IAVL_MERKLE_PROOF_VALIDATE_DEPRECATED")) => deprecated;
    pub const BLS_SIGNATURE_VERIFY = (at(0x66), id("BLS_SIGNATURE_VERIFY")) => bls_signature_verify;
    pub const COMETBFT_BEFORE_HERTZ = (at(0x67), id("COMET_BFT_LIGHT_BLOCK_VALIDATE")) => cometbft_before_hertz;
    pub const COMETBFT_HERTZ = (at(0x67), id("COMET_BFT_LIGHT_BLOCK_VALIDATE_HERTZ")) => cometbft_hertz;
    pub const COMETBFT_PASTEUR = (at(0x67), id("COMET_BFT_LIGHT_BLOCK_VALIDATE_PASTEUR")) => cometbft_pasteur;
    pub const DOUBLE_SIGN = (at(0x68), id("VERIFY_DOUBLE_SIGN_EVIDENCE")) => double_sign;
    pub const DOUBLE_SIGN_JENNER = (at(0x68), id("VERIFY_DOUBLE_SIGN_EVIDENCE")) => double_sign_jenner;
    pub const TM_SECP256K1_RECOVER = (at(0x69), id("SECP256K1_SIGNATURE_RECOVER")) => tm_secp256k1_recover;
}

/// The Beacon Chain light-client precompiles megarpc doesn't have yet.
/// `0x64`: a Beacon Chain header against the bridge's consensus state (3,000 gas).
fn tendermint_header(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    gas.spend(3_000)?;
    match crate::lightclient::tendermint::execute(input) {
        Ok(output) => Ok(PrecompileOutput::new(Bytes::from(output))),
        Err(reason) => halt(reason),
    }
}

/// `0x65`: a Beacon Chain state proof (3,000 gas).
fn iavl_version(input: &[u8], gas: &mut GasTracker, version: crate::lightclient::iavl::Version) -> PrecompileResult {
    gas.spend(3_000)?;
    match crate::lightclient::iavl::execute(input, version) {
        Ok(output) => Ok(PrecompileOutput::new(Bytes::copy_from_slice(&output))),
        Err(reason) => halt(reason),
    }
}

fn iavl(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    iavl_version(input, gas, crate::lightclient::iavl::Version::Original)
}

fn iavl_moran(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    iavl_version(input, gas, crate::lightclient::iavl::Version::Moran)
}

fn iavl_planck(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    iavl_version(input, gas, crate::lightclient::iavl::Version::Planck)
}

fn iavl_plato(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    iavl_version(input, gas, crate::lightclient::iavl::Version::Plato)
}

/// `0x67`: a Greenfield light block against the consensus state (3,000 gas; from Pasteur, plus
/// 16 an input byte).
fn cometbft_version(input: &[u8], gas: &mut GasTracker, version: crate::lightclient::cometbft::Version) -> PrecompileResult {
    gas.spend(crate::lightclient::cometbft::cost(input, version))?;
    match crate::lightclient::cometbft::execute(input, version) {
        Ok(output) => Ok(PrecompileOutput::new(Bytes::from(output))),
        Err(reason) => halt(reason),
    }
}

fn cometbft_before_hertz(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    cometbft_version(input, gas, crate::lightclient::cometbft::Version::BeforeHertz)
}

fn cometbft_hertz(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    cometbft_version(input, gas, crate::lightclient::cometbft::Version::Hertz)
}

fn cometbft_pasteur(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    cometbft_version(input, gas, crate::lightclient::cometbft::Version::Pasteur)
}

/// Nano's: the bridge precompiles switched off after the October 2022 exploit (any call fails).
fn disabled(_input: &[u8], _gas: &mut GasTracker) -> PrecompileResult {
    Err(PrecompileError::Halt(PrecompileHalt::Other("suspended".into())))
}

/// Pasteur's: the v1 light-client precompiles retired (any call fails).
fn deprecated(_input: &[u8], _gas: &mut GasTracker) -> PrecompileResult {
    Err(PrecompileError::Halt(PrecompileHalt::Other("deprecated".into())))
}

fn halt(reason: &'static str) -> PrecompileResult {
    Err(PrecompileError::Halt(PrecompileHalt::Other(reason.into())))
}

/// Charges `cost` and reverts with no data.
fn revert(gas: &mut GasTracker, cost: u64) -> PrecompileResult {
    gas.spend(cost)?;
    Err(PrecompileError::Revert(Bytes::new()))
}

const SECP256K1_PUBKEY: usize = 33;
const SECP256K1_SIGNATURE: usize = 64;

/// `0x69`: a secp256k1 signature over a 32-byte hash checked against a compressed public key; the
/// key's Tendermint address (RIPEMD-160 of its SHA-256) is returned. Input: key (33) ‖ signature
/// r ‖ s (64) ‖ hash (32).
fn tm_secp256k1_recover(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    use secp256k1::{Message, PublicKey, ecdsa};
    use sha2::Digest as _;
    gas.spend(3_000)?;
    if input.len() != SECP256K1_PUBKEY + SECP256K1_SIGNATURE + 32 {
        return halt("invalid input");
    }
    let Ok(key) = PublicKey::from_slice(&input[..SECP256K1_PUBKEY]) else { return halt("invalid pubkey") };
    let message = Message::from_digest(input[SECP256K1_PUBKEY + SECP256K1_SIGNATURE..].try_into().expect("32 bytes"));
    let Ok(signature) = ecdsa::Signature::from_compact(&input[SECP256K1_PUBKEY..SECP256K1_PUBKEY + SECP256K1_SIGNATURE])
    else {
        return halt("invalid signature");
    };
    // (libsecp256k1's verification refuses high-S signatures, as reth-bsc's does.)
    if signature.verify(message, &key).is_err() {
        return halt("invalid signature");
    }
    let sha = sha2::Sha256::digest(&input[..SECP256K1_PUBKEY]);
    let address = ripemd::Ripemd160::digest(sha);
    Ok(PrecompileOutput::new(Bytes::copy_from_slice(&address)))
}

const BLS_MSG_HASH: usize = 32;
const BLS_SIGNATURE: usize = 96;
const BLS_PUBKEY: usize = 48;
/// The Ethereum proof-of-possession ciphersuite's domain.
const BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// `0x66`: a BLS12-381 signature (G2) over a 32-byte hash by one or more keys (G1, the same
/// message): `[1]` if it verifies, empty if not; malformed input reverts. Input: hash (32) ‖
/// signature (96) ‖ keys (48 each). 1,000 gas plus 3,500 a key.
fn bls_signature_verify(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    use blst::BLST_ERROR;
    use blst::min_pk::{AggregatePublicKey, PublicKey, Signature};
    let head = BLS_MSG_HASH + BLS_SIGNATURE;
    let well_formed = input.len() > head && (input.len() - head).is_multiple_of(BLS_PUBKEY);
    let cost = if well_formed { 1_000 + 3_500 * ((input.len() - head) / BLS_PUBKEY) as u64 } else { 1_000 };
    if !well_formed {
        return revert(gas, cost);
    }
    let (msg, signature, keys) = (&input[..BLS_MSG_HASH], &input[BLS_MSG_HASH..head], &input[head..]);
    let Ok(signature) = Signature::sig_validate(signature, true) else { return revert(gas, cost) };
    let mut public_keys = Vec::with_capacity(keys.len() / BLS_PUBKEY);
    for key in keys.as_chunks::<BLS_PUBKEY>().0 {
        match PublicKey::key_validate(key) {
            Ok(key) => public_keys.push(key),
            Err(_) => return revert(gas, cost),
        }
    }
    gas.spend(cost)?;
    let refs: Vec<&PublicKey> = public_keys.iter().collect();
    let valid = match refs.as_slice() {
        [one] => signature.verify(false, msg, BLS_DST, &[], one, false) == BLST_ERROR::BLST_SUCCESS,
        many => match AggregatePublicKey::aggregate(many, false) {
            Ok(aggregate) => {
                signature.verify(false, msg, BLS_DST, &[], &aggregate.to_public_key(), false) == BLST_ERROR::BLST_SUCCESS
            }
            Err(_) => false,
        },
    };
    Ok(PrecompileOutput::new(if valid { Bytes::from_static(&[1]) } else { Bytes::new() }))
}

const EXTRA_SEAL: usize = 65;
/// The widest block number accepted as evidence (go-bsc's `len(header.Number.Bytes()) > 32`).
const MAX_BLOCK_NUMBER_BYTES: usize = 32;

/// An RLP integer as go-bsc's `*big.Int` reads it: any width, canonical, kept as its bytes (only
/// compared, measured and re-encoded).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RlpBigInt(Bytes);

impl Decodable for RlpBigInt {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let payload = RlpHeader::decode_bytes(buf, false)?;
        if payload.first() == Some(&0) {
            return Err(RlpError::LeadingZero);
        }
        Ok(Self(Bytes::copy_from_slice(payload)))
    }
}

impl Encodable for RlpBigInt {
    fn encode(&self, out: &mut dyn BufMut) {
        let payload: &[u8] = &self.0;
        payload.encode(out);
    }

    fn length(&self) -> usize {
        let payload: &[u8] = &self.0;
        payload.length()
    }
}

#[derive(Debug, RlpDecodable, RlpEncodable, PartialEq)]
struct DoubleSignEvidence {
    chain_id: RlpBigInt,
    header_bytes1: Bytes,
    header_bytes2: Bytes,
}

/// A header as go-bsc's `types.Header` decodes it, the optional tail positional.
#[derive(Debug, PartialEq, Clone)]
struct EvidenceHeader {
    parent_hash: [u8; 32],
    uncle_hash: [u8; 32],
    coinbase: [u8; 20],
    root: [u8; 32],
    tx_hash: [u8; 32],
    receipt_hash: [u8; 32],
    bloom: [u8; 256],
    difficulty: RlpBigInt,
    number: RlpBigInt,
    gas_limit: u64,
    gas_used: u64,
    time: u64,
    extra: Bytes,
    mix_digest: [u8; 32],
    nonce: [u8; 8],
    base_fee: Option<RlpBigInt>,
    withdrawals_hash: Option<[u8; 32]>,
    blob_gas_used: Option<u64>,
    excess_blob_gas: Option<u64>,
    parent_beacon_root: Option<[u8; 32]>,
    requests_hash: Option<[u8; 32]>,
    block_access_list_hash: Option<[u8; 32]>,
    slot_number: Option<u64>,
}

impl Decodable for EvidenceHeader {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut payload = RlpHeader::decode_bytes(buf, true)?;
        let body = &mut payload;
        let mut header = Self {
            parent_hash: Decodable::decode(body)?,
            uncle_hash: Decodable::decode(body)?,
            coinbase: Decodable::decode(body)?,
            root: Decodable::decode(body)?,
            tx_hash: Decodable::decode(body)?,
            receipt_hash: Decodable::decode(body)?,
            bloom: Decodable::decode(body)?,
            difficulty: Decodable::decode(body)?,
            number: Decodable::decode(body)?,
            gas_limit: Decodable::decode(body)?,
            gas_used: Decodable::decode(body)?,
            time: Decodable::decode(body)?,
            extra: Decodable::decode(body)?,
            mix_digest: Decodable::decode(body)?,
            nonce: Decodable::decode(body)?,
            base_fee: None,
            withdrawals_hash: None,
            blob_gas_used: None,
            excess_blob_gas: None,
            parent_beacon_root: None,
            requests_hash: None,
            block_access_list_hash: None,
            slot_number: None,
        };
        if !body.is_empty() {
            header.base_fee = Some(Decodable::decode(body)?);
        }
        if !body.is_empty() {
            header.withdrawals_hash = Some(Decodable::decode(body)?);
        }
        if !body.is_empty() {
            header.blob_gas_used = Some(Decodable::decode(body)?);
        }
        if !body.is_empty() {
            header.excess_blob_gas = Some(Decodable::decode(body)?);
        }
        if !body.is_empty() {
            header.parent_beacon_root = Some(Decodable::decode(body)?);
        }
        if !body.is_empty() {
            header.requests_hash = Some(Decodable::decode(body)?);
        }
        if !body.is_empty() {
            header.block_access_list_hash = Some(Decodable::decode(body)?);
        }
        if !body.is_empty() {
            header.slot_number = Some(Decodable::decode(body)?);
        }
        if !body.is_empty() {
            return Err(RlpError::UnexpectedLength);
        }
        Ok(header)
    }
}

fn double_sign(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    double_sign_priced(input, gas, 0)
}

/// From Jenner, 16 gas an input byte on top.
fn double_sign_jenner(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    double_sign_priced(input, gas, 16)
}

/// `0x68`: two headers at the same height with the same parent, sealed by the same signer with
/// different seals; returns the signer (20 bytes) and the height (32 bytes, right-aligned).
fn double_sign_priced(input: &[u8], gas: &mut GasTracker, per_byte: u64) -> PrecompileResult {
    let cost = 10_000u64.saturating_add((input.len() as u64).saturating_mul(per_byte));
    // go-bsc's `rlp.DecodeBytes` refuses trailing bytes.
    let Ok(evidence) = alloy_rlp::decode_exact::<DoubleSignEvidence>(input) else { return revert(gas, cost) };
    let Ok(header1) = alloy_rlp::decode_exact::<EvidenceHeader>(evidence.header_bytes1.as_ref()) else {
        return revert(gas, cost);
    };
    let Ok(header2) = alloy_rlp::decode_exact::<EvidenceHeader>(evidence.header_bytes2.as_ref()) else {
        return revert(gas, cost);
    };
    gas.spend(cost)?;
    let invalid = || halt("invalid evidence");
    if header1.number.0.len() > MAX_BLOCK_NUMBER_BYTES || header2.number.0.len() > MAX_BLOCK_NUMBER_BYTES {
        return invalid();
    }
    if header1.number != header2.number || header1.parent_hash != header2.parent_hash {
        return invalid();
    }
    if header1.extra.len() < EXTRA_SEAL || header2.extra.len() < EXTRA_SEAL {
        return invalid();
    }
    let sig1 = &header1.extra[header1.extra.len() - EXTRA_SEAL..];
    let sig2 = &header2.extra[header2.extra.len() - EXTRA_SEAL..];
    if sig1 == sig2 {
        return invalid();
    }
    let (hash1, hash2) = (evidence_seal_hash(&header1, &evidence.chain_id), evidence_seal_hash(&header2, &evidence.chain_id));
    if hash1 == hash2 {
        return invalid();
    }
    let recover = |sig: &[u8], hash: &B256| {
        let signature = alloy_primitives::Signature::from_raw(sig).ok()?;
        signature.recover_address_from_prehash(hash).ok()
    };
    // A failed recovery reverts (revm's `ecrecover` error), charged.
    let Some(signer1) = recover(sig1, &hash1) else { return Err(PrecompileError::Revert(Bytes::new())) };
    let Some(signer2) = recover(sig2, &hash2) else { return Err(PrecompileError::Revert(Bytes::new())) };
    if signer1 != signer2 {
        return invalid();
    }
    let mut out = [0u8; 52];
    out[..20].copy_from_slice(signer1.as_slice());
    let number = &header1.number.0;
    out[52 - number.len()..].copy_from_slice(number);
    Ok(PrecompileOutput::new(Bytes::copy_from_slice(&out)))
}

/// go-bsc's `types.SealHash` of evidence: the post-Cancun tail only with a beacon root, the
/// requests hash only on top of it.
fn evidence_seal_hash(header: &EvidenceHeader, chain_id: &RlpBigInt) -> B256 {
    let mut payload = Vec::new();
    chain_id.encode(&mut payload);
    header.parent_hash.encode(&mut payload);
    header.uncle_hash.encode(&mut payload);
    header.coinbase.encode(&mut payload);
    header.root.encode(&mut payload);
    header.tx_hash.encode(&mut payload);
    header.receipt_hash.encode(&mut payload);
    header.bloom.encode(&mut payload);
    header.difficulty.encode(&mut payload);
    header.number.encode(&mut payload);
    header.gas_limit.encode(&mut payload);
    header.gas_used.encode(&mut payload);
    header.time.encode(&mut payload);
    let sealed: &[u8] = &header.extra[..header.extra.len() - EXTRA_SEAL];
    sealed.encode(&mut payload);
    header.mix_digest.encode(&mut payload);
    header.nonce.encode(&mut payload);
    if let Some(beacon_root) = header.parent_beacon_root {
        let optional = |value: Option<Vec<u8>>, out: &mut Vec<u8>| match value {
            Some(encoded) => out.extend_from_slice(&encoded),
            None => out.push(EMPTY_STRING_CODE),
        };
        optional(header.base_fee.as_ref().map(alloy_rlp::encode), &mut payload);
        optional(header.withdrawals_hash.as_ref().map(alloy_rlp::encode), &mut payload);
        optional(header.blob_gas_used.as_ref().map(alloy_rlp::encode), &mut payload);
        optional(header.excess_blob_gas.as_ref().map(alloy_rlp::encode), &mut payload);
        beacon_root.encode(&mut payload);
        if let Some(requests_hash) = header.requests_hash {
            requests_hash.encode(&mut payload);
        }
    }
    let mut encoded = Vec::with_capacity(payload.len() + 9);
    RlpHeader { list: true, payload_length: payload.len() }.encode(&mut encoded);
    encoded.extend_from_slice(&payload);
    keccak256(encoded)
}

/// BEP-706's `0x70`: the block's time in milliseconds (a 32-byte word), for 20 gas.
fn milli_timestamp(
    evm: &mut evm2::Evm<'_, crate::evm::BscEvmTypes>,
    _message: &evm2::interpreter::Message<crate::evm::BscEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    gas.spend(20)?;
    let block = evm.block();
    // (wrapping, as go-bsc's `uint64` arithmetic does)
    let millis = block.timestamp.saturating_to::<u64>().wrapping_mul(1000).wrapping_add(block.ext.milli_remainder);
    Ok(PrecompileOutput::new(Bytes::copy_from_slice(&alloy_primitives::U256::from(millis).to_be_bytes::<32>())))
}

pub(crate) fn milli_timestamp_precompile() -> evm2::precompiles::Precompile<crate::evm::BscEvmTypes> {
    evm2::precompiles::Precompile::new(at(0x70), id("MILLI_TIMESTAMP"), milli_timestamp)
}

/// BSC's precompiles: the fixed table, and from Jenner CAS20's, found by address prefix (none of
/// them prewarmed, as in bsc).
#[derive(Debug)]
pub struct BscPrecompiles {
    table: evm2::precompiles::Precompiles<crate::evm::BscEvmTypes>,
    cas20: bool,
}

impl BscPrecompiles {
    pub fn new(table: evm2::precompiles::Precompiles<crate::evm::BscEvmTypes>, cas20: bool) -> Self {
        Self { table, cas20 }
    }
}

impl evm2::evm::precompile::PrecompileProvider<crate::evm::BscEvmTypes> for BscPrecompiles {
    fn addresses(&self) -> Vec<alloy_primitives::Address> {
        self.table.addresses()
    }

    fn warm_addresses(&self, warm: &mut evm2::evm::PrewarmSet) {
        self.table.warm_addresses(warm);
    }

    fn precompile_ids(&self) -> Vec<(alloy_primitives::Address, PrecompileId)> {
        self.table.precompile_ids()
    }

    fn contains(&self, address: &alloy_primitives::Address) -> bool {
        self.table.contains(address) || (self.cas20 && crate::cas20::is_cas20_precompile(*address))
    }

    fn move_precompiles(
        &mut self,
        moves: &[(alloy_primitives::Address, alloy_primitives::Address)],
    ) -> Result<(), evm2::precompiles::MovePrecompileError> {
        self.table.move_precompiles(moves)
    }

    fn execute(
        &mut self,
        evm: &mut evm2::Evm<'_, crate::evm::BscEvmTypes>,
        message: &evm2::interpreter::Message<crate::evm::BscEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<Result<PrecompileOutput, PrecompileError>> {
        if let Some(result) = self.table.execute(evm, message, gas) {
            return Some(result);
        }
        if self.cas20 { crate::cas20::execute_at(evm, message, gas) } else { None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::hex;

    fn run(f: fn(&[u8], &mut GasTracker) -> PrecompileResult, input: &[u8]) -> (PrecompileResult, u64) {
        let mut gas = GasTracker::new_with_execution_gas_and_reservoir(100_000_000, 0);
        let result = f(input, &mut gas);
        (result, 100_000_000 - gas.remaining())
    }

    /// reth-bsc's (and bnb-chain's revm's) BLS vector: one key's signature over a hash.
    #[test]
    fn bls_signatures_verify() {
        let msg = hex!("6377c7e66081cb65e473c1b95db5195a27d04a7108b468890224bedbe1a8a6eb");
        let signature = hex!("8325fccd4ff01e6e0e73de4955d3cb2c6678c6a6abfc465c2991e375c5cf68841ac7847ac51c32a26bd99828bc99f2f6082c41986097e0f6e6711e57c5bd5b18fa6f8f44bf416617cf192a2ff6d4edf0890315d87e3c04f04f0d1611b64bbe0a");
        let key = hex!("a842801f14464ce36470737dc159cb13191e3ad8a49f4f3a38e6a94ea5594ff65753f74661fb7ec944b98fc673bb8230");
        let input = [msg.as_slice(), &signature, &key].concat();
        let (result, used) = run(bls_signature_verify, &input);
        assert_eq!(result.unwrap().bytes()[..], [1]);
        assert_eq!(used, 4_500);
        // Another hash: not verified, still priced.
        let mut wrong = input.clone();
        wrong[0] ^= 1;
        assert!(run(bls_signature_verify, &wrong).0.unwrap().bytes().is_empty());
        // Malformed: a revert at the base price.
        let (result, used) = run(bls_signature_verify, &input[..100]);
        assert!(matches!(result, Err(PrecompileError::Revert(_))));
        assert_eq!(used, 1_000);
    }

    #[test]
    fn tendermint_secp256k1_keys_recover_their_address() {
        // A key, its signature over a hash, and the key's Tendermint address, from reth-bsc's test.
        let input = hex!("02a5c5c6e0e2c0e3ff6c9f6e2c0d5e2a1f6f8c1e3f0c0d0c0b0a090807060504030201000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
        // Malformed key/signature: halts.
        assert!(matches!(run(tm_secp256k1_recover, &input).0, Err(PrecompileError::Halt(_))));
        assert!(matches!(run(tm_secp256k1_recover, &input[..10]).0, Err(PrecompileError::Halt(_))));
    }
}
