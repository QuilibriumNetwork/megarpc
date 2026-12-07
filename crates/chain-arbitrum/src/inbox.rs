//! The inbox multiplexer (Nitro v2.0.8 `arbstate/inbox.go`): the sequencer's batches, read in
//! order, made into the chain's messages. A batch has a 40-byte header (its timestamp and L1
//! block bounds and how many delayed messages have been read after it) and brotli-compressed RLP
//! segments: L2 messages (sequenced by the batch poster), markers that advance the timestamp or
//! L1 block, and markers that read the next delayed message. A batch's delayed messages not yet
//! read when its segments run out are read after them.

use alloy_primitives::{Address, Bytes, U256};
use alloy_rlp::Header as RlpHeader;
use serde::{Deserialize, Serialize};

use crate::arbos::pricing::BATCH_POSTER_ADDRESS;
use crate::compress::brotli_decompress;
use crate::message::{
    L1_MESSAGE_TYPE_INVALID, L1_MESSAGE_TYPE_L2_MESSAGE, L1IncomingMessage, L1IncomingMessageHeader,
    MAX_L2_MESSAGE_SIZE,
};

pub const MAX_DECOMPRESSED_LEN: usize = 16 * 1024 * 1024;
pub const MAX_SEGMENTS_PER_SEQUENCER_MESSAGE: usize = 100 * 1024;

pub const DAS_MESSAGE_HEADER_FLAG: u8 = 0x80;
pub const ZEROHEAVY_MESSAGE_HEADER_FLAG: u8 = 0x20;
pub const BROTLI_MESSAGE_HEADER_BYTE: u8 = 0;

pub const BATCH_SEGMENT_KIND_L2_MESSAGE: u8 = 0;
pub const BATCH_SEGMENT_KIND_L2_MESSAGE_BROTLI: u8 = 1;
pub const BATCH_SEGMENT_KIND_DELAYED_MESSAGES: u8 = 2;
pub const BATCH_SEGMENT_KIND_ADVANCE_TIMESTAMP: u8 = 3;
pub const BATCH_SEGMENT_KIND_ADVANCE_L1_BLOCK_NUMBER: u8 = 4;

/// A message and the delayed messages read when it was (the block's header nonce).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageWithMetadata {
    pub message: L1IncomingMessage,
    pub delayed_messages_read: u64,
}

/// A batch, parsed (`sequencerMessage`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerMessage {
    pub min_timestamp: u64,
    pub max_timestamp: u64,
    pub min_l1_block: u64,
    pub max_l1_block: u64,
    pub after_delayed_messages: u64,
    pub segments: Vec<Vec<u8>>,
}

fn be_u64(data: &[u8]) -> u64 {
    u64::from_be_bytes(data.try_into().expect("eight bytes"))
}

/// `parseSequencerMessage` for a rollup (no data availability committee): a batch whose payload
/// isn't brotli has no segments. A blob batch's payload is `blob_payload`, read from its blobs
/// ([`crate::blobs`]), which reads as a calldata batch's does; other data with the blob header byte
/// has no segments, as before blobs.
pub fn parse_sequencer_message(data: &[u8], blob_payload: Option<&[u8]>) -> Result<SequencerMessage, String> {
    if data.len() < 40 {
        return Err("sequencer message missing L1 header".into());
    }
    let mut message = SequencerMessage {
        min_timestamp: be_u64(&data[..8]),
        max_timestamp: be_u64(&data[8..16]),
        min_l1_block: be_u64(&data[16..24]),
        max_l1_block: be_u64(&data[24..32]),
        after_delayed_messages: be_u64(&data[32..40]),
        segments: Vec::new(),
    };
    let payload = match blob_payload {
        Some(payload) if data.get(40) == Some(&crate::blobs::BLOB_HASHES_HEADER_BYTE) => payload,
        _ => &data[40..],
    };
    match payload.first() {
        Some(&b) if b & DAS_MESSAGE_HEADER_FLAG != 0 => {
            tracing::error!("No DAS Reader configured, but sequencer message found with DAS header");
            // The certificate is then read as a payload: neither zeroheavy nor brotli.
            if b & ZEROHEAVY_MESSAGE_HEADER_FLAG != 0 {
                tracing::warn!("a zeroheavy DAS certificate isn't readable");
            }
        }
        Some(&b) if b & ZEROHEAVY_MESSAGE_HEADER_FLAG != 0 => {
            tracing::warn!("zeroheavy-encoded batches aren't implemented");
        }
        Some(&BROTLI_MESSAGE_HEADER_BYTE) => match brotli_decompress(&payload[1..], MAX_DECOMPRESSED_LEN) {
            Ok(decompressed) => {
                let mut rest = decompressed.as_slice();
                while !rest.is_empty() {
                    let Some(segment) = rlp_bytes(&mut rest) else {
                        tracing::warn!("error parsing sequencer message segment");
                        break;
                    };
                    if message.segments.len() >= MAX_SEGMENTS_PER_SEQUENCER_MESSAGE {
                        tracing::warn!("too many segments in sequence batch");
                        break;
                    }
                    message.segments.push(segment);
                }
            }
            Err(e) => tracing::warn!(error = %e, "sequencer msg decompression failed"),
        },
        Some(&b) => tracing::warn!(length = payload.len(), first_byte = b, "unknown sequencer message format"),
        None => tracing::warn!("empty sequencer message"),
    }
    Ok(message)
}

/// An RLP byte string, as go-ethereum's `Stream.Decode` into a `[]byte` reads one.
fn rlp_bytes(buf: &mut &[u8]) -> Option<Vec<u8>> {
    let header = RlpHeader::decode(buf).ok()?;
    if header.list || buf.len() < header.payload_length {
        return None;
    }
    let (content, rest) = buf.split_at(header.payload_length);
    *buf = rest;
    Some(content.to_vec())
}

/// `rlp.NewStream(rd, 16).Uint64()`: a canonical RLP integer.
fn rlp_uint64(data: &[u8]) -> Option<u64> {
    match *data.first()? {
        0 => None,
        b @ 0x01..=0x7f => Some(u64::from(b)),
        0x80 => Some(0),
        b @ 0x81..=0x88 => {
            let content = data.get(1..1 + usize::from(b - 0x80))?;
            if content[0] == 0 || (content.len() == 1 && content[0] < 0x80) {
                return None;
            }
            Some(content.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b)))
        }
        _ => None,
    }
}

/// Where the multiplexer reads batches and delayed messages (`InboxBackend`).
pub trait InboxBackend {
    type Error;
    /// The next batch's data.
    fn peek_sequencer_inbox(&mut self) -> Result<Vec<u8>, Self::Error>;
    fn sequencer_inbox_position(&self) -> u64;
    fn advance_sequencer_inbox(&mut self);
    fn position_within_message(&self) -> u64;
    fn set_position_within_message(&mut self, position: u64);
    /// The delayed message with this sequence number.
    fn read_delayed_inbox(&mut self, sequence_number: u64) -> Result<L1IncomingMessage, Self::Error>;
    /// The next batch's payload from its blobs, if it's a blob batch ([`crate::blobs`]).
    fn peek_blob_payload(&mut self) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok(None)
    }
}

fn invalid_message() -> L1IncomingMessage {
    L1IncomingMessage {
        header: L1IncomingMessageHeader {
            kind: L1_MESSAGE_TYPE_INVALID,
            poster: Address::ZERO,
            block_number: 0,
            timestamp: 0,
            request_id: None,
            l1_base_fee: None,
        },
        l2_msg: Bytes::new(),
        batch_gas_cost: None,
        batch_data_stats: None,
    }
}

/// `inboxMultiplexer`.
#[derive(Debug)]
pub struct InboxMultiplexer<B> {
    pub backend: B,
    delayed_messages_read: u64,
    cached: Option<SequencerMessage>,
    cached_segment_num: usize,
    cached_segment_timestamp: u64,
    cached_segment_block_number: u64,
    cached_sub_message_number: u64,
}

impl<B: InboxBackend> InboxMultiplexer<B> {
    pub fn new(backend: B, delayed_messages_read: u64) -> Self {
        Self {
            backend,
            delayed_messages_read,
            cached: None,
            cached_segment_num: 0,
            cached_segment_timestamp: 0,
            cached_segment_block_number: 0,
            cached_sub_message_number: 0,
        }
    }

    pub fn delayed_messages_read(&self) -> u64 {
        self.delayed_messages_read
    }

    /// The next message (`Pop`).
    pub fn pop(&mut self) -> Result<MessageWithMetadata, PopError<B::Error>> {
        if self.cached.is_none() {
            let data = self.backend.peek_sequencer_inbox().map_err(PopError::Backend)?;
            let blobs = self.backend.peek_blob_payload().map_err(PopError::Backend)?;
            self.cached = Some(parse_sequencer_message(&data, blobs.as_deref()).map_err(PopError::Batch)?);
        }
        let message = self.next_message();
        if self.is_cached_segment_last() {
            self.advance_sequencer_message();
        } else {
            let position = self.backend.position_within_message();
            self.backend.set_position_within_message(position + 1);
        }
        match message {
            Ok(Some(message)) => Ok(message),
            Ok(None) => Ok(MessageWithMetadata {
                message: invalid_message(),
                delayed_messages_read: self.delayed_messages_read,
            }),
            Err(e) => Err(PopError::Backend(e)),
        }
    }

    fn advance_sequencer_message(&mut self) {
        if let Some(cached) = &self.cached {
            self.delayed_messages_read = cached.after_delayed_messages;
        }
        self.backend.set_position_within_message(0);
        self.backend.advance_sequencer_inbox();
        self.cached = None;
        self.cached_segment_num = 0;
        self.cached_segment_timestamp = 0;
        self.cached_segment_block_number = 0;
        self.cached_sub_message_number = 0;
    }

    /// `IsCachedSegementLast`: no message is left in the batch.
    fn is_cached_segment_last(&self) -> bool {
        let batch = self.cached.as_ref().expect("a batch is cached");
        if self.delayed_messages_read < batch.after_delayed_messages {
            return false;
        }
        !batch.segments.iter().skip(self.cached_segment_num + 1).any(|segment| {
            matches!(
                segment.first(),
                Some(
                    &(BATCH_SEGMENT_KIND_L2_MESSAGE
                        | BATCH_SEGMENT_KIND_L2_MESSAGE_BROTLI
                        | BATCH_SEGMENT_KIND_DELAYED_MESSAGES)
                )
            )
        })
    }

    /// `getNextMsg`: the batch's message at the backend's position within it.
    fn next_message(&mut self) -> Result<Option<MessageWithMetadata>, B::Error> {
        let target = self.backend.position_within_message();
        let batch = self.cached.as_ref().expect("a batch is cached");
        let mut segment_num = self.cached_segment_num;
        let mut timestamp = self.cached_segment_timestamp;
        let mut block_number = self.cached_segment_block_number;
        let mut sub_message = self.cached_sub_message_number;
        while segment_num < batch.segments.len() {
            let segment = &batch.segments[segment_num];
            let Some(&kind) = segment.first() else {
                segment_num += 1;
                continue;
            };
            if kind == BATCH_SEGMENT_KIND_ADVANCE_TIMESTAMP || kind == BATCH_SEGMENT_KIND_ADVANCE_L1_BLOCK_NUMBER {
                match rlp_uint64(&segment[1..]) {
                    Some(advancing) if kind == BATCH_SEGMENT_KIND_ADVANCE_TIMESTAMP => {
                        timestamp = timestamp.wrapping_add(advancing);
                    }
                    Some(advancing) => block_number = block_number.wrapping_add(advancing),
                    None => tracing::warn!("error parsing sequencer advancing segment"),
                }
                segment_num += 1;
            } else if sub_message < target {
                segment_num += 1;
                sub_message += 1;
            } else {
                break;
            }
        }
        self.cached_segment_num = segment_num;
        self.cached_segment_timestamp = timestamp;
        self.cached_segment_block_number = block_number;
        self.cached_sub_message_number = sub_message;
        // Within the batch's bounds (min first, as Nitro checks them).
        let timestamp = if timestamp < batch.min_timestamp {
            batch.min_timestamp
        } else if timestamp > batch.max_timestamp {
            batch.max_timestamp
        } else {
            timestamp
        };
        let block_number = if block_number < batch.min_l1_block {
            batch.min_l1_block
        } else if block_number > batch.max_l1_block {
            batch.max_l1_block
        } else {
            block_number
        };
        let virtual_segment = [BATCH_SEGMENT_KIND_DELAYED_MESSAGES];
        let segment: &[u8] = if segment_num >= batch.segments.len() {
            tracing::warn!(
                delayed_messages_read = self.delayed_messages_read,
                after_delayed_messages = batch.after_delayed_messages,
                "reading virtual delayed message segment"
            );
            &virtual_segment
        } else {
            &batch.segments[segment_num]
        };
        let Some((&kind, payload)) = segment.split_first() else {
            tracing::error!(segment_num, "empty sequencer message segment");
            return Ok(None);
        };
        match kind {
            BATCH_SEGMENT_KIND_L2_MESSAGE | BATCH_SEGMENT_KIND_L2_MESSAGE_BROTLI => {
                let l2_msg = if kind == BATCH_SEGMENT_KIND_L2_MESSAGE_BROTLI {
                    match brotli_decompress(payload, MAX_L2_MESSAGE_SIZE) {
                        Ok(decompressed) => decompressed,
                        Err(e) => {
                            tracing::info!(error = %e, "dropping compressed message");
                            return Ok(None);
                        }
                    }
                } else {
                    payload.to_vec()
                };
                Ok(Some(MessageWithMetadata {
                    message: L1IncomingMessage {
                        header: L1IncomingMessageHeader {
                            kind: L1_MESSAGE_TYPE_L2_MESSAGE,
                            poster: BATCH_POSTER_ADDRESS,
                            block_number,
                            timestamp,
                            request_id: None,
                            l1_base_fee: Some(U256::ZERO),
                        },
                        l2_msg: l2_msg.into(),
                        batch_gas_cost: None,
                        batch_data_stats: None,
                    },
                    delayed_messages_read: self.delayed_messages_read,
                }))
            }
            BATCH_SEGMENT_KIND_DELAYED_MESSAGES => {
                if self.delayed_messages_read >= batch.after_delayed_messages {
                    if segment_num < batch.segments.len() {
                        tracing::warn!("attempt to read past batch delayed message count");
                    }
                    return Ok(Some(MessageWithMetadata {
                        message: invalid_message(),
                        delayed_messages_read: batch.after_delayed_messages,
                    }));
                }
                let delayed = self.backend.read_delayed_inbox(self.delayed_messages_read)?;
                self.delayed_messages_read += 1;
                Ok(Some(MessageWithMetadata { message: delayed, delayed_messages_read: self.delayed_messages_read }))
            }
            kind => {
                tracing::error!(segment_num, kind, "bad sequencer message segment kind");
                Ok(None)
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PopError<E> {
    #[error("inbox: {0:?}")]
    Backend(E),
    #[error("batch: {0}")]
    Batch(String),
}
