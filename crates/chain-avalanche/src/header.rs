//! C-Chain block headers (`graft/coreth/plugin/evm/customtypes`):
//!
//! ```text
//! [parent_hash, ommers_hash, beneficiary, state_root, transactions_root, receipts_root,
//!  logs_bloom, difficulty, number, gas_limit, gas_used, timestamp, extra_data, mix_hash, nonce,
//!  ext_data_hash, base_fee?, ext_data_gas_used?, block_gas_cost?, blob_gas_used?,
//!  excess_blob_gas?, parent_beacon_root?, time_milliseconds?, min_delay_excess?,
//!  target_exponent?, min_price_exponent?, settled_height?, settled_gas_unix?,
//!  settled_gas_numerator?, settled_excess?]
//! ```
//!
//! The ext data hash commits to the block's atomic transactions; the optional tail grew by
//! upgrade (Apricot Phase 3's base fee, 4's ext data gas and block gas cost, Etna's Cancun
//! fields, Granite's millisecond time and ACP-226 delay excess, Helicon's ACP-176 and ACP-283
//! votes and SAE's settlement markers). A present field forces every earlier one, absent ones
//! written as empty strings. There is no withdrawals root.

use alloy_consensus::Header;
use alloy_primitives::{B256, Bytes, U256, keccak256};
use alloy_rlp::{Decodable, Encodable, Header as RlpHeader};
use bytes::BufMut;
use serde::{Deserialize, Serialize};

/// The fields a C-Chain header adds to Ethereum's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderExt {
    pub ext_data_hash: B256,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext_data_gas_used: Option<U256>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_gas_cost: Option<U256>,
    #[serde(
        rename = "timestampMilliseconds",
        default,
        skip_serializing_if = "Option::is_none",
        with = "alloy_serde::quantity::opt"
    )]
    pub time_milliseconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub min_delay_excess: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub target_exponent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub min_price_exponent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub settled_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub settled_gas_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub settled_gas_numerator: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub settled_excess: Option<u64>,
}

/// A block's settlement markers (`hook.Settled`): the last block it settles and that block's
/// executed gas time. All zero (or absent) for a block that settles itself: one from before
/// Helicon (SAE calls them synchronous).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Settled {
    pub height: u64,
    pub gas_unix: u64,
    pub gas_numerator: u64,
    pub excess: u64,
}

impl Settled {
    /// Whether the block settles itself (`Settled.Self`).
    pub fn is_self(&self) -> bool {
        *self == Self::default()
    }
}

/// A C-Chain header, with the block's ext data: the header commits to its hash, and megarpc keeps
/// it with the header (it is part of the block's body on the wire) so the executor and indexer
/// have it wherever the header goes. It isn't part of the block hash.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AvalancheHeader {
    /// Ethereum's fields (no withdrawals root, requests hash or access list hash).
    #[serde(flatten)]
    pub inner: Header,
    #[serde(flatten)]
    pub ext: HeaderExt,
    /// The block's atomic transactions, encoded (`blockExtraData` on the RPC).
    #[serde(rename = "blockExtraData", default)]
    pub ext_data: Bytes,
    /// From Helicon, the block's own post-state root, as the later header that settles it
    /// commits (the driver sets it when it has that header; [`crate::root`]). reth checks the
    /// state root it computes against this; the header's own field holds the settled block's.
    #[serde(skip)]
    pub own_state_root: Option<B256>,
}

impl AsRef<Self> for AvalancheHeader {
    fn as_ref(&self) -> &Self {
        self
    }
}

/// One of the optional tail's fields, as `rlpgen` writes it: absent ones are empty strings.
enum Tail {
    Num(Option<U256>),
    U64(Option<u64>),
    Hash(Option<B256>),
}

impl Tail {
    fn present(&self) -> bool {
        match self {
            Self::Num(v) => v.is_some(),
            Self::U64(v) => v.is_some(),
            Self::Hash(v) => v.is_some(),
        }
    }

    fn length(&self) -> usize {
        match self {
            Self::Num(Some(v)) => v.length(),
            Self::U64(Some(v)) => v.length(),
            Self::Hash(Some(v)) => v.length(),
            _ => 1,
        }
    }

    fn encode(&self, out: &mut dyn BufMut) {
        match self {
            Self::Num(Some(v)) => v.encode(out),
            Self::U64(Some(v)) => v.encode(out),
            Self::Hash(Some(v)) => v.encode(out),
            _ => out.put_u8(alloy_rlp::EMPTY_STRING_CODE),
        }
    }
}

impl AvalancheHeader {
    /// Whether the block settles itself (it predates Helicon).
    pub fn settled(&self) -> Settled {
        let e = &self.ext;
        match (e.settled_height, e.settled_gas_unix, e.settled_gas_numerator, e.settled_excess) {
            (Some(height), Some(gas_unix), Some(gas_numerator), Some(excess)) => {
                Settled { height, gas_unix, gas_numerator, excess }
            }
            _ => Settled::default(),
        }
    }

    /// The block's time to the millisecond (Granite on), else its second.
    pub fn time_ms(&self) -> u64 {
        self.ext.time_milliseconds.unwrap_or(self.inner.timestamp * 1000)
    }

    /// The tail, up to its last present field.
    fn tail(&self) -> Vec<Tail> {
        let (h, e) = (&self.inner, &self.ext);
        let mut tail = vec![
            Tail::Num(h.base_fee_per_gas.map(U256::from)),
            Tail::Num(e.ext_data_gas_used),
            Tail::Num(e.block_gas_cost),
            Tail::U64(h.blob_gas_used),
            Tail::U64(h.excess_blob_gas),
            Tail::Hash(h.parent_beacon_block_root),
            Tail::U64(e.time_milliseconds),
            Tail::U64(e.min_delay_excess),
            Tail::U64(e.target_exponent),
            Tail::U64(e.min_price_exponent),
            Tail::U64(e.settled_height),
            Tail::U64(e.settled_gas_unix),
            Tail::U64(e.settled_gas_numerator),
            Tail::U64(e.settled_excess),
        ];
        let len = tail.iter().rposition(Tail::present).map_or(0, |i| i + 1);
        tail.truncate(len);
        tail
    }

    fn payload_length(&self, tail: &[Tail]) -> usize {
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
            + h.mix_hash.length()
            + h.nonce.length()
            + self.ext.ext_data_hash.length()
            + tail.iter().map(Tail::length).sum::<usize>()
    }

    /// The block hash: keccak of the header's RLP.
    pub fn hash_slow(&self) -> B256 {
        keccak256(alloy_rlp::encode(self))
    }
}

impl Encodable for AvalancheHeader {
    fn encode(&self, out: &mut dyn BufMut) {
        let tail = self.tail();
        RlpHeader { list: true, payload_length: self.payload_length(&tail) }.encode(out);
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
        h.mix_hash.encode(out);
        h.nonce.encode(out);
        self.ext.ext_data_hash.encode(out);
        for field in &tail {
            field.encode(out);
        }
    }

    fn length(&self) -> usize {
        let payload = self.payload_length(&self.tail());
        RlpHeader { list: true, payload_length: payload }.length() + payload
    }
}

/// Decodes an optional hash: an empty string is an absent one.
fn decode_hash(buf: &mut &[u8]) -> alloy_rlp::Result<Option<B256>> {
    if buf.first() == Some(&alloy_rlp::EMPTY_STRING_CODE) {
        *buf = &buf[1..];
        return Ok(None);
    }
    B256::decode(buf).map(Some)
}

impl Decodable for AvalancheHeader {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let rlp = RlpHeader::decode(buf)?;
        if !rlp.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        if buf.len() < rlp.payload_length {
            return Err(alloy_rlp::Error::InputTooShort);
        }
        let (mut body, rest) = buf.split_at(rlp.payload_length);
        let b = &mut body;
        let mut inner = Header {
            parent_hash: Decodable::decode(b)?,
            ommers_hash: Decodable::decode(b)?,
            beneficiary: Decodable::decode(b)?,
            state_root: Decodable::decode(b)?,
            transactions_root: Decodable::decode(b)?,
            receipts_root: Decodable::decode(b)?,
            logs_bloom: Decodable::decode(b)?,
            difficulty: Decodable::decode(b)?,
            number: Decodable::decode(b)?,
            gas_limit: Decodable::decode(b)?,
            gas_used: Decodable::decode(b)?,
            timestamp: Decodable::decode(b)?,
            extra_data: Bytes::decode(b)?,
            mix_hash: Decodable::decode(b)?,
            nonce: Decodable::decode(b)?,
            ..Default::default()
        };
        let mut ext = HeaderExt { ext_data_hash: Decodable::decode(b)?, ..Default::default() };
        macro_rules! next {
            ($field:expr, $decode:expr) => {
                if !b.is_empty() {
                    $field = $decode;
                }
            };
        }
        next!(inner.base_fee_per_gas, Some(u64::decode(b)?));
        next!(ext.ext_data_gas_used, Some(U256::decode(b)?));
        next!(ext.block_gas_cost, Some(U256::decode(b)?));
        next!(inner.blob_gas_used, Some(u64::decode(b)?));
        next!(inner.excess_blob_gas, Some(u64::decode(b)?));
        next!(inner.parent_beacon_block_root, decode_hash(b)?);
        next!(ext.time_milliseconds, Some(u64::decode(b)?));
        next!(ext.min_delay_excess, Some(u64::decode(b)?));
        next!(ext.target_exponent, Some(u64::decode(b)?));
        next!(ext.min_price_exponent, Some(u64::decode(b)?));
        next!(ext.settled_height, Some(u64::decode(b)?));
        next!(ext.settled_gas_unix, Some(u64::decode(b)?));
        next!(ext.settled_gas_numerator, Some(u64::decode(b)?));
        next!(ext.settled_excess, Some(u64::decode(b)?));
        if !b.is_empty() {
            return Err(alloy_rlp::Error::ListLengthMismatch {
                expected: rlp.payload_length,
                got: rlp.payload_length - b.len(),
            });
        }
        *buf = rest;
        Ok(Self { inner, ext, ext_data: Bytes::new(), own_state_root: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Headers as the RPC serves them hash to their own hash: genesis, a block before Apricot
    /// Phase 3 (no tail), one with Apricot Phase 4's fields, one from Granite and one from
    /// Helicon with settlement markers.
    #[test]
    fn hashes_match_the_chain() {
        let blocks: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../testdata/headers.json")).expect("test headers parse");
        assert!(blocks.len() >= 5);
        for block in blocks {
            let header: AvalancheHeader = serde_json::from_value(block.clone()).unwrap();
            let hash: B256 = serde_json::from_value(block["hash"].clone()).unwrap();
            assert_eq!(header.hash_slow(), hash, "block {}", header.inner.number);
            let encoded = alloy_rlp::encode(&header);
            let decoded = AvalancheHeader::decode(&mut encoded.as_slice()).unwrap();
            assert_eq!(decoded, AvalancheHeader { ext_data: Bytes::new(), ..header });
        }
    }
}

mod traits {
    use alloy_consensus::BlockHeader;
    use alloy_primitives::{Address, B64, B256, BlockNumber, Bloom, Bytes, Sealable, U256};
    use bytes::BufMut;
    use reth_primitives_traits::InMemorySize;
    use reth_primitives_traits::header::HeaderMut;

    use super::{AvalancheHeader, HeaderExt};

    impl Sealable for AvalancheHeader {
        fn hash_slow(&self) -> B256 {
            AvalancheHeader::hash_slow(self)
        }
    }

    impl InMemorySize for AvalancheHeader {
        fn size(&self) -> usize {
            self.inner.size() + size_of::<HeaderExt>() + self.ext_data.len()
        }
    }

    impl BlockHeader for AvalancheHeader {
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
            self.own_state_root.unwrap_or(self.inner.state_root)
        }
        fn transactions_root(&self) -> B256 {
            self.inner.transactions_root
        }
        fn receipts_root(&self) -> B256 {
            self.inner.receipts_root
        }
        fn withdrawals_root(&self) -> Option<B256> {
            None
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
            Some(self.inner.mix_hash)
        }
        fn nonce(&self) -> Option<B64> {
            Some(self.inner.nonce)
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
            None
        }
        fn block_access_list_hash(&self) -> Option<B256> {
            None
        }
        fn slot_number(&self) -> Option<u64> {
            None
        }
        fn extra_data(&self) -> &Bytes {
            &self.inner.extra_data
        }
    }

    impl HeaderMut for AvalancheHeader {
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

    impl reth_primitives_traits::BlockHeader for AvalancheHeader {}

    /// Database encoding: which C-Chain fields are present (a `u16` mask), the ext data hash and
    /// the present ones, the ext data (`u32` length first), the block's own state root (a
    /// presence byte first), then the Ethereum header as reth stores it.
    impl reth_codecs::Compact for AvalancheHeader {
        fn to_compact<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) -> usize {
            let e = &self.ext;
            let u64s = [
                e.time_milliseconds,
                e.min_delay_excess,
                e.target_exponent,
                e.min_price_exponent,
                e.settled_height,
                e.settled_gas_unix,
                e.settled_gas_numerator,
                e.settled_excess,
            ];
            let mut mask = 0u16;
            if e.ext_data_gas_used.is_some() {
                mask |= 1;
            }
            if e.block_gas_cost.is_some() {
                mask |= 2;
            }
            for (i, v) in u64s.iter().enumerate() {
                if v.is_some() {
                    mask |= 4 << i;
                }
            }
            buf.put_u16(mask);
            buf.put_slice(e.ext_data_hash.as_slice());
            let mut written = 2 + 32;
            for v in [e.ext_data_gas_used, e.block_gas_cost].into_iter().flatten() {
                buf.put_slice(&v.to_be_bytes::<32>());
                written += 32;
            }
            for v in u64s.into_iter().flatten() {
                buf.put_u64(v);
                written += 8;
            }
            buf.put_u32(self.ext_data.len() as u32);
            buf.put_slice(&self.ext_data);
            written += 4 + self.ext_data.len();
            match self.own_state_root {
                Some(root) => {
                    buf.put_u8(1);
                    buf.put_slice(root.as_slice());
                    written += 33;
                }
                None => {
                    buf.put_u8(0);
                    written += 1;
                }
            }
            written + self.inner.to_compact(buf)
        }

        fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
            let mask = u16::from_be_bytes([buf[0], buf[1]]);
            let mut rest = &buf[2..];
            let mut ext = HeaderExt { ext_data_hash: B256::from_slice(&rest[..32]), ..Default::default() };
            rest = &rest[32..];
            let big = |bit: u16, rest: &mut &[u8]| {
                (mask & bit != 0).then(|| {
                    let v = U256::from_be_slice(&rest[..32]);
                    *rest = &rest[32..];
                    v
                })
            };
            ext.ext_data_gas_used = big(1, &mut rest);
            ext.block_gas_cost = big(2, &mut rest);
            let small = |i: u32, rest: &mut &[u8]| {
                (mask & (4 << i) != 0).then(|| {
                    let v = u64::from_be_bytes(rest[..8].try_into().expect("eight bytes"));
                    *rest = &rest[8..];
                    v
                })
            };
            ext.time_milliseconds = small(0, &mut rest);
            ext.min_delay_excess = small(1, &mut rest);
            ext.target_exponent = small(2, &mut rest);
            ext.min_price_exponent = small(3, &mut rest);
            ext.settled_height = small(4, &mut rest);
            ext.settled_gas_unix = small(5, &mut rest);
            ext.settled_gas_numerator = small(6, &mut rest);
            ext.settled_excess = small(7, &mut rest);
            let data_len = u32::from_be_bytes(rest[..4].try_into().expect("four bytes")) as usize;
            let ext_data = Bytes::copy_from_slice(&rest[4..4 + data_len]);
            rest = &rest[4 + data_len..];
            let own_state_root = match rest[0] {
                0 => {
                    rest = &rest[1..];
                    None
                }
                _ => {
                    let root = B256::from_slice(&rest[1..33]);
                    rest = &rest[33..];
                    Some(root)
                }
            };
            let consumed = buf.len() - rest.len();
            let (inner, rest) = alloy_consensus::Header::from_compact(rest, len.saturating_sub(consumed));
            (Self { inner, ext, ext_data, own_state_root }, rest)
        }
    }

    impl reth_codecs::Compress for AvalancheHeader {
        type Compressed = Vec<u8>;

        fn compress_to_buf<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) {
            let _ = reth_codecs::Compact::to_compact(self, buf);
        }
    }

    impl reth_codecs::Decompress for AvalancheHeader {
        fn decompress(value: &[u8]) -> Result<Self, reth_codecs::DecompressError> {
            Ok(<Self as reth_codecs::Compact>::from_compact(value, value.len()).0)
        }
    }
}

#[cfg(test)]
mod compact_tests {
    use reth_codecs::Compact;

    use super::*;

    #[test]
    fn compact_round_trips() {
        let blocks: Vec<serde_json::Value> = serde_json::from_str(include_str!("../testdata/headers.json")).unwrap();
        for block in blocks {
            let mut header: AvalancheHeader = serde_json::from_value(block).unwrap();
            header.own_state_root = header.inner.number.is_multiple_of(2).then_some(B256::repeat_byte(9));
            let mut buf = Vec::new();
            let len = header.to_compact(&mut buf);
            let (back, rest) = AvalancheHeader::from_compact(&buf, len);
            assert!(rest.is_empty());
            assert_eq!(back, header, "block {}", header.inner.number);
        }
    }
}
