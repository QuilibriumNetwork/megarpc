//! megarpc: Mantle's data availability before its blob batches (mantle-v2 v1.1.1's op-node,
//! `rollup/derive/calldata_source.go` and `op-service/eigenda`, MIT), in three eras by the L1
//! block a batch is in:
//!
//! - **Mantle DA**: the batcher stored each batch's frames in Mantle DA (EigenLayer's DataLayr,
//!   run by Mantle) and confirmed the store on L1 through its `DataLayrServiceManager`. A block's
//!   frames are those of the store its first `ConfirmDataStore(uint32 nextStoreId, bytes32)` log
//!   names (store `nextStoreId - 1`), an RLP list of frame data; nothing else in the block counts,
//!   not even its batch inbox transactions.
//! - **EigenDA calldata**: the batcher's inbox transactions carry, after the version byte `0xed`,
//!   a protobuf `CalldataFrame` ([`decode_calldata_frame`]): a frame inline, or a reference to an
//!   EigenDA V1 blob whose payload, cut to its length, is an RLP list of frame data. Mainnet's
//!   references carry an eigenda-proxy commitment (read with `GET /get/0x<commitment>`), Mantle
//!   Sepolia's the blob's batch header hash and index (read from EigenDA V1's disperser).
//! - **Blobs** (from the last calldata reference on): Mantle's blob format, then OP's standard
//!   one ([`crate::mantle::mantle_blob_frames`]).
//!
//! The eras' L1 boundaries come from the chains ([`mantle_da_eras`]). Neither Mantle DA nor the
//! EigenDA V1 blobs are served publicly any more: deriving the first two eras needs a source that
//! still has them.

#![allow(clippy::doc_markdown)] // (product names: EigenDA, DataLayr)

use alloc::vec::Vec;
use alloy_primitives::{Address, B256, Bytes, address, b256};

/// `keccak256("ConfirmDataStore(uint32,bytes32)")`.
pub const CONFIRM_DATA_STORE_TOPIC: B256 =
    b256!("0xfbb7f4f1b0b9ad9e75d69d22c364e13089418d86fcb5106792a53046c0fb33aa");

/// The version byte of an EigenDA calldata batch (`DerivationVersionEigenda`).
pub const EIGENDA_DERIVATION_VERSION: u8 = 0xed;

/// A Mantle chain's eras before its blob batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MantleDaEras {
    /// The `DataLayrServiceManager` whose `ConfirmDataStore` logs name the Mantle DA era's stores.
    pub data_layr_service_manager: Address,
    /// The first L1 block of the EigenDA calldata era (after the last `ConfirmDataStore`).
    pub eigenda_from_l1: u64,
    /// The time of the batcher's last EigenDA calldata batch: blocks produced after it are all in
    /// blob batches.
    pub last_calldata_reference: u64,
}

/// The eras of Mantle mainnet (5000) and Mantle Sepolia (5003), from the chains: mainnet's last
/// `ConfirmDataStore` is in L1 block 22,079,283 and its first EigenDA calldata batch in 22,079,377,
/// its last in 24,280,354 (2026-01-21) and its first blob batch in 24,280,401; Mantle Sepolia's are
/// 6,281,670, 6,281,675, 9,794,008 (2025-12-08) and 9,794,056.
pub const fn mantle_da_eras(chain_id: u64) -> Option<MantleDaEras> {
    match chain_id {
        5000 => Some(MantleDaEras {
            data_layr_service_manager: address!("0x5BD63a7ECc13b955C4F57e3F12A64c10263C14c1"),
            eigenda_from_l1: 22_079_284,
            last_calldata_reference: 1_768_964_675,
        }),
        5003 => Some(MantleDaEras {
            data_layr_service_manager: address!("0xd7f17171896461a6eb74f95df3f9b0d966a8a907"),
            eigenda_from_l1: 6_281_671,
            last_calldata_reference: 1_765_174_776,
        }),
        _ => None,
    }
}

/// The data stores a block's logs confirm, in order: for each `ConfirmDataStore` log from
/// `manager` (topic 0 the event's, data the two words of `(uint32, bytes32)` or more), the first
/// word's low 32 bits less one
/// (wrapping, as Go's `uint32`). The block's frames are the first of these stores whose frames
/// decode.
pub fn confirmed_data_stores<'a>(
    logs: impl IntoIterator<Item = &'a alloy_primitives::Log>,
    manager: Address,
) -> Vec<u32> {
    logs.into_iter()
        .filter(|log| {
            log.address == manager && log.data.topics().first() == Some(&CONFIRM_DATA_STORE_TOPIC)
        })
        .filter_map(|log| {
            let data = &log.data.data;
            (data.len() >= 64).then(|| {
                let next = u32::from_be_bytes([data[28], data[29], data[30], data[31]]);
                next.wrapping_sub(1)
            })
        })
        .collect()
}

/// A reference to an EigenDA V1 blob (`FrameRef`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameRef {
    /// The blob's batch header hash (field 1).
    pub batch_header_hash: Bytes,
    /// The blob's index in its batch (field 2).
    pub blob_index: u32,
    /// The L1 block EigenDA's operator state was read at (field 3).
    pub reference_block_number: u32,
    /// The quorums the blob was dispersed to (field 4).
    pub quorum_ids: Vec<u32>,
    /// The payload's length: the blob's data past it is padding (field 5).
    pub blob_length: u32,
    /// The disperser's request id (field 100).
    pub request_id: Bytes,
    /// An eigenda-proxy commitment (field 101); empty when the blob is read by batch header hash
    /// and index.
    pub commitment: Bytes,
}

/// An EigenDA calldata batch's content (`CalldataFrame`'s `oneof`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalldataFrame {
    /// Frame data inline (field 1).
    Frame(Bytes),
    /// A reference to an EigenDA blob holding an RLP list of frame data (field 2).
    FrameRef(FrameRef),
}

/// Why a protobuf message doesn't decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProtoError {
    /// A varint, a length or a field runs past the end.
    #[error("truncated protobuf")]
    Truncated,
    /// A varint longer than ten bytes, or a value that doesn't fit its field.
    #[error("malformed protobuf varint")]
    Varint,
    /// A wire type a field can't have.
    #[error("protobuf wire type {0} for field {1}")]
    WireType(u8, u64),
    /// Neither `frame` nor `frame_ref` is set.
    #[error("empty CalldataFrame")]
    Empty,
}

fn varint(data: &[u8], at: &mut usize) -> Result<u64, ProtoError> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *data.get(*at).ok_or(ProtoError::Truncated)?;
        *at += 1;
        if shift == 63 && byte > 1 {
            return Err(ProtoError::Varint);
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Ok(value);
        }
    }
    Err(ProtoError::Varint)
}

enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

/// A message's fields in order (unknown fields included, for the caller to skip).
fn fields(data: &[u8]) -> Result<Vec<(u64, Value<'_>)>, ProtoError> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let key = varint(data, &mut at)?;
        let (field, wire) = (key >> 3, (key & 7) as u8);
        let value = match wire {
            0 => Value::Varint(varint(data, &mut at)?),
            1 => {
                let end = at.checked_add(8).filter(|e| *e <= data.len()).ok_or(ProtoError::Truncated)?;
                at = end;
                continue;
            }
            2 => {
                let len = usize::try_from(varint(data, &mut at)?).map_err(|_| ProtoError::Truncated)?;
                let end = at.checked_add(len).filter(|e| *e <= data.len()).ok_or(ProtoError::Truncated)?;
                let bytes = &data[at..end];
                at = end;
                Value::Bytes(bytes)
            }
            5 => {
                let end = at.checked_add(4).filter(|e| *e <= data.len()).ok_or(ProtoError::Truncated)?;
                at = end;
                continue;
            }
            w => return Err(ProtoError::WireType(w, field)),
        };
        out.push((field, value));
    }
    Ok(out)
}

const fn uint32(value: u64) -> u32 {
    // (proto3 truncates a uint32 field's varint to its low 32 bits)
    value as u32
}

fn frame_ref(data: &[u8]) -> Result<FrameRef, ProtoError> {
    let mut out = FrameRef::default();
    for (field, value) in fields(data)? {
        match (field, value) {
            (1, Value::Bytes(b)) => out.batch_header_hash = Bytes::copy_from_slice(b),
            (2, Value::Varint(v)) => out.blob_index = uint32(v),
            (3, Value::Varint(v)) => out.reference_block_number = uint32(v),
            (4, Value::Varint(v)) => out.quorum_ids.push(uint32(v)),
            // (packed repeated)
            (4, Value::Bytes(b)) => {
                let mut at = 0;
                while at < b.len() {
                    out.quorum_ids.push(uint32(varint(b, &mut at)?));
                }
            }
            (5, Value::Varint(v)) => out.blob_length = uint32(v),
            (100, Value::Bytes(b)) => out.request_id = Bytes::copy_from_slice(b),
            (101, Value::Bytes(b)) => out.commitment = Bytes::copy_from_slice(b),
            (1 | 100 | 101, Value::Varint(_)) => return Err(ProtoError::WireType(0, field)),
            (2 | 3 | 5, Value::Bytes(_)) => return Err(ProtoError::WireType(2, field)),
            _ => {}
        }
    }
    Ok(out)
}

/// Decodes a `CalldataFrame` (the bytes after an EigenDA batch's version byte). As protobuf's
/// `oneof`, the last of `frame` and `frame_ref` given wins; unknown fields are skipped.
pub fn decode_calldata_frame(data: &[u8]) -> Result<CalldataFrame, ProtoError> {
    let mut out = None;
    for (field, value) in fields(data)? {
        match (field, value) {
            (1, Value::Bytes(b)) => out = Some(CalldataFrame::Frame(Bytes::copy_from_slice(b))),
            (2, Value::Bytes(b)) => out = Some(CalldataFrame::FrameRef(frame_ref(b)?)),
            (1 | 2, Value::Varint(_)) => return Err(ProtoError::WireType(0, field)),
            _ => {}
        }
    }
    out.ok_or(ProtoError::Empty)
}

/// An EigenDA V1 blob's data as its disperser returns it, without the zero byte that starts each
/// 32-byte symbol (`RemoveEmptyByteFromPaddedBytes`; a last partial symbol loses its first byte
/// too).
pub fn eigenda_v1_payload(padded: &[u8]) -> Vec<u8> {
    padded.chunks(32).flat_map(|symbol| symbol.get(1..).unwrap_or_default()).copied().collect()
}

/// The frames an EigenDA blob's payload holds: its first `blob_length` bytes (all of it if
/// shorter) as an RLP list of frame data, `None` if they aren't one.
pub fn eigenda_blob_frames(payload: &[u8], blob_length: u32) -> Option<Vec<Bytes>> {
    let end = payload.len().min(blob_length as usize);
    crate::mantle::mantle_blob_frames(&payload[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Log, LogData, hex};

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../testdata/mantle/da-eras.json")).unwrap()
    }

    fn input(tx: &serde_json::Value) -> Vec<u8> {
        hex::decode(tx["input"].as_str().unwrap()).unwrap()
    }

    /// Mantle Sepolia's `confirmDataStore` in L1 block 5,571,670 names store 9,409 (its log says
    /// the next is 9,410); the manager's other log (`InitDataStore`) doesn't count.
    #[test]
    fn a_confirmation_names_its_store() {
        let f = fixture();
        let logs: Vec<Log> = f["sepolia_confirm"]["logs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| {
                let topics = l["topics"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().parse().unwrap()).collect();
                let data: Bytes = l["data"].as_str().unwrap().parse().unwrap();
                Log { address: l["address"].as_str().unwrap().parse().unwrap(), data: LogData::new_unchecked(topics, data) }
            })
            .collect();
        let manager = mantle_da_eras(5003).unwrap().data_layr_service_manager;
        assert_eq!(confirmed_data_stores(&logs, manager), [9_409]);
        assert!(confirmed_data_stores(&logs, Address::ZERO).is_empty());
    }

    /// Mantle Sepolia's references name a blob by batch header hash and index (EigenDA V1 on
    /// Holesky); mainnet's carry an eigenda-proxy commitment (generic commitment `0x01`, EigenDA
    /// `0x00`, V1 certificate `0x00`, then the certificate's RLP).
    #[test]
    fn real_frame_references_decode() {
        let f = fixture();
        let sepolia = input(&f["sepolia_frame_ref"]);
        assert_eq!(sepolia[0], EIGENDA_DERIVATION_VERSION);
        let CalldataFrame::FrameRef(r) = decode_calldata_frame(&sepolia[1..]).unwrap() else { panic!() };
        assert_eq!(r.batch_header_hash[..], hex!("721977d8689a2bb3f76b18660575632f5c507d9251ca652e26d9bb24f28bc4d5"));
        assert_eq!((r.blob_index, r.reference_block_number, r.blob_length), (3_530, 1_970_656, 65_187));
        assert_eq!(r.quorum_ids, [0, 1]);
        assert!(r.commitment.is_empty());

        let mainnet = input(&f["mainnet_frame_ref"]);
        let CalldataFrame::FrameRef(r) = decode_calldata_frame(&mainnet[1..]).unwrap() else { panic!() };
        assert!(r.batch_header_hash.is_empty());
        assert_eq!((r.reference_block_number, r.blob_length), (22_079_303, 516_708));
        assert_eq!(r.quorum_ids, [0, 1]);
        assert_eq!(r.commitment.len(), 545);
        assert_eq!(r.commitment[..3], [0x01, 0x00, 0x00]);
    }

    #[test]
    fn inline_frames_and_malformed_messages() {
        // field 1, 3 bytes
        assert_eq!(decode_calldata_frame(&[0x0a, 3, 0, 1, 2]), Ok(CalldataFrame::Frame(Bytes::from_static(&[0, 1, 2]))));
        // the last of the oneof wins
        assert_eq!(
            decode_calldata_frame(&[0x12, 2, 0x10, 7, 0x0a, 1, 9]),
            Ok(CalldataFrame::Frame(Bytes::from_static(&[9])))
        );
        assert_eq!(decode_calldata_frame(&[]), Err(ProtoError::Empty));
        assert_eq!(decode_calldata_frame(&[0x0a, 5, 0]), Err(ProtoError::Truncated));
        assert_eq!(decode_calldata_frame(&[0x08, 1]), Err(ProtoError::WireType(0, 1)));
        // unknown fields are skipped
        assert_eq!(
            decode_calldata_frame(&[0x18, 5, 0x0a, 1, 4]),
            Ok(CalldataFrame::Frame(Bytes::from_static(&[4])))
        );
    }

    /// The disperser pads every 31 bytes with a leading zero; a payload comes back without them.
    #[test]
    fn v1_payloads_lose_each_symbols_first_byte() {
        let payload: Vec<u8> = (1..=70).collect();
        let mut padded = Vec::new();
        for chunk in payload.chunks(31) {
            padded.push(0);
            padded.extend_from_slice(chunk);
        }
        assert_eq!(padded.len(), 73);
        assert_eq!(eigenda_v1_payload(&padded), payload);
        assert!(eigenda_v1_payload(&[]).is_empty());
        assert!(eigenda_v1_payload(&[0]).is_empty());
    }

    #[test]
    fn blob_frames_are_cut_to_their_length() {
        let frames = alloc::vec![Bytes::from_static(&[0, 1]), Bytes::from_static(&[0, 2, 3])];
        let mut payload = alloy_rlp::encode(&frames);
        let length = payload.len() as u32;
        payload.extend_from_slice(&[0; 40]);
        assert_eq!(eigenda_blob_frames(&payload, length), Some(frames));
        assert_eq!(eigenda_blob_frames(&payload, length + 1), None);
    }
}
