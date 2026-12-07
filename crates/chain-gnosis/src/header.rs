//! Gnosis block headers.
//!
//! Before the merge, Gnosis blocks were sealed by AuRa validators. Where an
//! Ethereum header carries the proof-of-work mix hash and nonce, an AuRa
//! header carries the step (the validator's time slot) and the validator's
//! signature, and the block hash covers those instead:
//!
//! ```text
//! [parent_hash, ommers_hash, beneficiary, state_root, transactions_root,
//!  receipts_root, logs_bloom, difficulty, number, gas_limit, gas_used,
//!  timestamp, extra_data, step, signature, base_fee_per_gas?]
//! ```
//!
//! Since the merge, headers are Ethereum's. [`GnosisHeader`] is either.

use alloy_consensus::{BlockHeader, Header};
use alloy_primitives::{Address, B64, B256, BlockNumber, Bloom, Bytes, FixedBytes, Sealable, U256, keccak256};
use alloy_rlp::{Decodable, Encodable};
use bytes::BufMut;
use reth_primitives_traits::InMemorySize;
use reth_primitives_traits::header::HeaderMut;
use serde::{Deserialize, Serialize};

/// An AuRa validator's signature over a header without its seal.
pub type AuraSignature = FixedBytes<65>;

/// The seal of a pre-merge (AuRa) block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AuraSeal {
    /// `timestamp / step_duration`: whose turn it was to seal.
    #[serde(rename = "auraStep", with = "alloy_serde::quantity")]
    pub step: u64,
    #[serde(rename = "auraSeal")]
    pub signature: AuraSignature,
}

/// A Gnosis header: an Ethereum header, sealed by AuRa before the merge.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GnosisHeader {
    /// The header's fields. An AuRa header has no mix hash or nonce; they
    /// are zero here.
    #[serde(flatten)]
    pub inner: Header,
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub aura: Option<AuraSeal>,
}

impl From<Header> for GnosisHeader {
    fn from(inner: Header) -> Self {
        Self { inner, aura: None }
    }
}

impl AsRef<Self> for GnosisHeader {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl GnosisHeader {
    /// The fields an AuRa header has, in order, before its seal.
    fn aura_fields_length(&self, seal: &AuraSeal) -> usize {
        let h = &self.inner;
        h.parent_hash.length()
            + h.ommers_hash.length()
            + h.beneficiary.length()
            + h.state_root.length()
            + h.transactions_root.length()
            + h.receipts_root.length()
            + h.logs_bloom.length()
            + h.difficulty.length()
            + h.number.length()
            + h.gas_limit.length()
            + h.gas_used.length()
            + h.timestamp.length()
            + h.extra_data.length()
            + seal.step.length()
            + seal.signature.length()
            + h.base_fee_per_gas.map_or(0, |fee| fee.length())
    }

    /// The hash an AuRa validator signs: the header without its seal.
    pub fn bare_hash(&self) -> B256 {
        let h = &self.inner;
        let fields = [
            h.parent_hash.length(),
            h.ommers_hash.length(),
            h.beneficiary.length(),
            h.state_root.length(),
            h.transactions_root.length(),
            h.receipts_root.length(),
            h.logs_bloom.length(),
            h.difficulty.length(),
            h.number.length(),
            h.gas_limit.length(),
            h.gas_used.length(),
            h.timestamp.length(),
            h.extra_data.length(),
            h.base_fee_per_gas.map_or(0, |fee| fee.length()),
        ];
        let mut out = Vec::new();
        alloy_rlp::Header { list: true, payload_length: fields.iter().sum() }.encode(&mut out);
        self.encode_common(&mut out);
        if let Some(fee) = h.base_fee_per_gas {
            fee.encode(&mut out);
        }
        keccak256(out)
    }

    fn encode_common(&self, out: &mut dyn BufMut) {
        let h = &self.inner;
        h.parent_hash.encode(out);
        h.ommers_hash.encode(out);
        h.beneficiary.encode(out);
        h.state_root.encode(out);
        h.transactions_root.encode(out);
        h.receipts_root.encode(out);
        h.logs_bloom.encode(out);
        h.difficulty.encode(out);
        h.number.encode(out);
        h.gas_limit.encode(out);
        h.gas_used.encode(out);
        h.timestamp.encode(out);
        h.extra_data.encode(out);
    }

    fn decode_aura(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let rlp = alloy_rlp::Header::decode(buf)?;
        if !rlp.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        let started = buf.len();
        let mut inner = Header {
            parent_hash: Decodable::decode(buf)?,
            ommers_hash: Decodable::decode(buf)?,
            beneficiary: Decodable::decode(buf)?,
            state_root: Decodable::decode(buf)?,
            transactions_root: Decodable::decode(buf)?,
            receipts_root: Decodable::decode(buf)?,
            logs_bloom: Decodable::decode(buf)?,
            difficulty: Decodable::decode(buf)?,
            number: Decodable::decode(buf)?,
            gas_limit: Decodable::decode(buf)?,
            gas_used: Decodable::decode(buf)?,
            timestamp: Decodable::decode(buf)?,
            extra_data: Decodable::decode(buf)?,
            ..Default::default()
        };
        let seal = AuraSeal { step: Decodable::decode(buf)?, signature: Decodable::decode(buf)? };
        if started - buf.len() < rlp.payload_length {
            inner.base_fee_per_gas = Some(Decodable::decode(buf)?);
        }
        let consumed = started - buf.len();
        if consumed != rlp.payload_length {
            return Err(alloy_rlp::Error::ListLengthMismatch { expected: rlp.payload_length, got: consumed });
        }
        Ok(Self { inner, aura: Some(seal) })
    }

    /// Whether the RLP header at the front of `buf` is AuRa-sealed: its
    /// fourteenth item is the step, an integer of at most eight bytes,
    /// where an Ethereum header has its 32-byte mix hash.
    fn is_aura(buf: &[u8]) -> alloy_rlp::Result<bool> {
        let mut buf = buf;
        let rlp = alloy_rlp::Header::decode(&mut buf)?;
        if !rlp.list || buf.len() < rlp.payload_length {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        let mut fields = &buf[..rlp.payload_length];
        for _ in 0..13 {
            let item = alloy_rlp::Header::decode(&mut fields)?;
            if fields.len() < item.payload_length {
                return Err(alloy_rlp::Error::InputTooShort);
            }
            fields = &fields[item.payload_length..];
        }
        let item = alloy_rlp::Header::decode(&mut fields)?;
        Ok(item.payload_length != 32 || item.list)
    }
}

impl Encodable for GnosisHeader {
    fn encode(&self, out: &mut dyn BufMut) {
        let Some(seal) = &self.aura else { return self.inner.encode(out) };
        alloy_rlp::Header { list: true, payload_length: self.aura_fields_length(seal) }.encode(out);
        self.encode_common(out);
        seal.step.encode(out);
        seal.signature.encode(out);
        if let Some(fee) = self.inner.base_fee_per_gas {
            fee.encode(out);
        }
    }

    fn length(&self) -> usize {
        match &self.aura {
            None => self.inner.length(),
            Some(seal) => {
                let payload_length = self.aura_fields_length(seal);
                alloy_rlp::length_of_length(payload_length) + payload_length
            }
        }
    }
}

impl Decodable for GnosisHeader {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        if Self::is_aura(buf)? { Self::decode_aura(buf) } else { Ok(Header::decode(buf)?.into()) }
    }
}

impl Sealable for GnosisHeader {
    fn hash_slow(&self) -> B256 {
        match self.aura {
            None => self.inner.hash_slow(),
            Some(_) => {
                let mut out = Vec::with_capacity(self.length());
                self.encode(&mut out);
                keccak256(out)
            }
        }
    }
}

impl InMemorySize for GnosisHeader {
    fn size(&self) -> usize {
        self.inner.size() + size_of::<Option<AuraSeal>>()
    }
}

impl BlockHeader for GnosisHeader {
    fn parent_hash(&self) -> B256 {
        self.inner.parent_hash
    }
    fn ommers_hash(&self) -> B256 {
        self.inner.ommers_hash
    }
    fn beneficiary(&self) -> Address {
        self.inner.beneficiary
    }
    fn state_root(&self) -> B256 {
        self.inner.state_root
    }
    fn transactions_root(&self) -> B256 {
        self.inner.transactions_root
    }
    fn receipts_root(&self) -> B256 {
        self.inner.receipts_root
    }
    fn withdrawals_root(&self) -> Option<B256> {
        self.inner.withdrawals_root
    }
    fn logs_bloom(&self) -> Bloom {
        self.inner.logs_bloom
    }
    fn difficulty(&self) -> U256 {
        self.inner.difficulty
    }
    fn number(&self) -> BlockNumber {
        self.inner.number
    }
    fn gas_limit(&self) -> u64 {
        self.inner.gas_limit
    }
    fn gas_used(&self) -> u64 {
        self.inner.gas_used
    }
    fn timestamp(&self) -> u64 {
        self.inner.timestamp
    }
    fn mix_hash(&self) -> Option<B256> {
        self.aura.is_none().then_some(self.inner.mix_hash)
    }
    fn nonce(&self) -> Option<B64> {
        self.aura.is_none().then_some(self.inner.nonce)
    }
    fn base_fee_per_gas(&self) -> Option<u64> {
        self.inner.base_fee_per_gas
    }
    fn blob_gas_used(&self) -> Option<u64> {
        self.inner.blob_gas_used
    }
    fn excess_blob_gas(&self) -> Option<u64> {
        self.inner.excess_blob_gas
    }
    fn parent_beacon_block_root(&self) -> Option<B256> {
        self.inner.parent_beacon_block_root
    }
    fn requests_hash(&self) -> Option<B256> {
        self.inner.requests_hash
    }
    fn block_access_list_hash(&self) -> Option<B256> {
        self.inner.block_access_list_hash
    }
    fn slot_number(&self) -> Option<u64> {
        self.inner.slot_number
    }
    fn extra_data(&self) -> &Bytes {
        &self.inner.extra_data
    }
}

impl HeaderMut for GnosisHeader {
    fn set_parent_hash(&mut self, hash: B256) {
        self.inner.set_parent_hash(hash);
    }
    fn set_block_number(&mut self, number: BlockNumber) {
        self.inner.set_block_number(number);
    }
    fn set_timestamp(&mut self, timestamp: u64) {
        self.inner.set_timestamp(timestamp);
    }
    fn set_state_root(&mut self, state_root: B256) {
        self.inner.set_state_root(state_root);
    }
    fn set_difficulty(&mut self, difficulty: U256) {
        self.inner.set_difficulty(difficulty);
    }
    fn set_mix_hash(&mut self, mix_hash: B256) {
        self.inner.set_mix_hash(mix_hash);
    }
    fn set_extra_data(&mut self, extra_data: Bytes) {
        self.inner.set_extra_data(extra_data);
    }
    fn set_parent_beacon_block_root(&mut self, root: Option<B256>) {
        self.inner.set_parent_beacon_block_root(root);
    }
}

impl reth_primitives_traits::BlockHeader for GnosisHeader {}

/// Database encoding: a seal marker (and the seal), then the header as reth
/// stores Ethereum headers.
impl reth_codecs::Compact for GnosisHeader {
    fn to_compact<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) -> usize {
        let mut written = 1;
        match &self.aura {
            None => buf.put_u8(0),
            Some(seal) => {
                buf.put_u8(1);
                buf.put_u64(seal.step);
                buf.put_slice(seal.signature.as_slice());
                written += 8 + 65;
            }
        }
        written + self.inner.to_compact(buf)
    }

    fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
        let (aura, rest) = match buf[0] {
            0 => (None, &buf[1..]),
            _ => {
                let step = u64::from_be_bytes(buf[1..9].try_into().expect("eight bytes"));
                let signature = AuraSignature::from_slice(&buf[9..74]);
                (Some(AuraSeal { step, signature }), &buf[74..])
            }
        };
        let consumed = buf.len() - rest.len();
        let (inner, rest) = Header::from_compact(rest, len.saturating_sub(consumed));
        (Self { inner, aura }, rest)
    }
}

impl reth_codecs::Compress for GnosisHeader {
    type Compressed = Vec<u8>;

    fn compress_to_buf<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) {
        let _ = reth_codecs::Compact::to_compact(self, buf);
    }
}

impl reth_codecs::Decompress for GnosisHeader {
    fn decompress(value: &[u8]) -> Result<Self, reth_codecs::DecompressError> {
        Ok(<Self as reth_codecs::Compact>::from_compact(value, value.len()).0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block as JSON-RPC returns it, from `tests/fixtures`.
    pub(crate) fn fixture(name: &str) -> (GnosisHeader, B256) {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let block = &json["result"];
        let header: GnosisHeader = serde_json::from_value(block.clone()).unwrap();
        (header, block["hash"].as_str().unwrap().parse().unwrap())
    }

    #[test]
    fn hashes_match_the_chain() {
        for (name, aura) in [
            ("block-1.json", true),
            ("block-19040768.json", true),
            ("block-25349824.json", false),
            ("block-48812381.json", false),
        ] {
            let (header, hash) = fixture(name);
            assert_eq!(header.aura.is_some(), aura, "{name}");
            assert_eq!(header.hash_slow(), hash, "{name}");

            let mut rlp = Vec::new();
            header.encode(&mut rlp);
            assert_eq!(rlp.len(), header.length(), "{name}");
            assert_eq!(GnosisHeader::decode(&mut rlp.as_slice()).unwrap(), header, "{name}");

            let mut compact = Vec::new();
            let len = reth_codecs::Compact::to_compact(&header, &mut compact);
            let (decoded, _) = <GnosisHeader as reth_codecs::Compact>::from_compact(&compact, len);
            assert_eq!(decoded, header, "{name}");
        }
    }

    #[test]
    fn the_seal_signs_the_bare_header() {
        // Block 1's sealer is its beneficiary.
        let (header, _) = fixture("block-1.json");
        let seal = header.aura.unwrap();
        let signature = alloy_primitives::Signature::from_raw(seal.signature.as_slice()).unwrap();
        let signer = signature.recover_address_from_prehash(&header.bare_hash()).unwrap();
        assert_eq!(signer, header.inner.beneficiary);
    }
}
