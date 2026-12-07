//! Bitcoin's P2P messages, as rust-bitcoin's types, over either transport: v1 (a header of the
//! network's magic, the command, the payload's length and checksum) or v2 (BIP-324: encrypted
//! packets whose contents start with a one-byte message id, or 0 and the 12-byte command).
//!
//! Blocks stay serialized: the kernel takes them as they came, and only their header is read
//! here; a block served goes out as the kernel stored it ([`Outgoing::Raw`]).

use bitcoin::consensus::encode::{self, Decodable, Encodable, VarInt};
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::p2p::message::{CommandString, NetworkMessage};

/// Core's `MAX_PROTOCOL_MESSAGE_LENGTH`.
pub const MAX_MESSAGE: usize = 4_000_000;

/// BIP-324's short message ids (Core's `V2_MESSAGE_IDS`): index `i` is the command sent as the
/// one byte `i`; 0 and the empty slots mean the 12-byte command follows.
pub const V2_IDS: [&str; 38] = [
    "",
    "addr",
    "block",
    "blocktxn",
    "cmpctblock",
    "feefilter",
    "filteradd",
    "filterclear",
    "filterload",
    "getblocks",
    "getblocktxn",
    "getdata",
    "getheaders",
    "headers",
    "inv",
    "mempool",
    "merkleblock",
    "notfound",
    "ping",
    "pong",
    "sendcmpct",
    "tx",
    "getcfilters",
    "cfilter",
    "getcfheaders",
    "cfheaders",
    "getcfcheckpt",
    "cfcheckpt",
    "addrv2",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "feature",
];

#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    #[error("{command}: {error}")]
    Decode { command: String, error: encode::Error },
    #[error("{0}: trailing bytes")]
    Trailing(String),
    #[error("a block message of {0} bytes")]
    ShortBlock(usize),
    #[error("a v2 message with no id")]
    Empty,
    #[error("a command that isn't ASCII")]
    Command,
    #[error("{0}")]
    Invalid(&'static str),
}

/// A message received.
#[derive(Debug)]
pub enum Message {
    /// A block, as serialized (with witnesses).
    Block(Vec<u8>),
    Other(NetworkMessage),
}

/// The block's header hash, in the order blocks carry it.
pub fn block_hash(raw: &[u8]) -> Option<[u8; 32]> {
    raw.get(..80).map(|h| sha256d::Hash::hash(h).to_byte_array())
}

/// The headers in a `headers` message: a count, then each header and a zero transaction count.
fn decode_headers(mut r: &[u8]) -> Result<Vec<bitcoin::block::Header>, encode::Error> {
    let count = VarInt::consensus_decode(&mut r)?.0 as usize;
    if count > 2000 {
        return Err(encode::Error::ParseFailed("more than 2000 headers"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(bitcoin::block::Header::consensus_decode(&mut r)?);
        if VarInt::consensus_decode(&mut r)?.0 != 0 {
            return Err(encode::Error::ParseFailed("a header with transactions"));
        }
    }
    if !r.is_empty() {
        return Err(encode::Error::ParseFailed("trailing bytes"));
    }
    Ok(out)
}

/// A message from its command and payload.
pub fn decode(command: &str, payload: Vec<u8>) -> Result<Message, MessageError> {
    fn get<T: Decodable>(command: &str, payload: &[u8]) -> Result<T, MessageError> {
        let mut r = payload;
        let value = T::consensus_decode_from_finite_reader(&mut r)
            .map_err(|error| MessageError::Decode { command: command.to_owned(), error })?;
        // A version message may carry fields newer than any this reads.
        if !r.is_empty() && command != "version" {
            return Err(MessageError::Trailing(command.to_owned()));
        }
        Ok(value)
    }
    let p = payload.as_slice();
    Ok(Message::Other(match command {
        "block" => {
            if payload.len() < 81 {
                return Err(MessageError::ShortBlock(payload.len()));
            }
            return Ok(Message::Block(payload));
        }
        "version" => NetworkMessage::Version(get(command, p)?),
        "verack" => NetworkMessage::Verack,
        "addr" => NetworkMessage::Addr(get(command, p)?),
        "addrv2" => NetworkMessage::AddrV2(get(command, p)?),
        "inv" => NetworkMessage::Inv(get(command, p)?),
        "getdata" => NetworkMessage::GetData(get(command, p)?),
        "notfound" => NetworkMessage::NotFound(get(command, p)?),
        "getheaders" => NetworkMessage::GetHeaders(get(command, p)?),
        "getblocks" => NetworkMessage::GetBlocks(get(command, p)?),
        "headers" => NetworkMessage::Headers(
            decode_headers(p).map_err(|error| MessageError::Decode { command: command.to_owned(), error })?,
        ),
        "ping" => NetworkMessage::Ping(get(command, p)?),
        "pong" => NetworkMessage::Pong(get(command, p)?),
        "sendheaders" => NetworkMessage::SendHeaders,
        "sendaddrv2" => NetworkMessage::SendAddrV2,
        "wtxidrelay" => NetworkMessage::WtxidRelay,
        "getaddr" => NetworkMessage::GetAddr,
        "mempool" => NetworkMessage::MemPool,
        "feefilter" => NetworkMessage::FeeFilter(get(command, p)?),
        "sendcmpct" => {
            // BIP-152: the announce field must be 0 or 1 (Core treats more as misbehaviour).
            if p.first().is_some_and(|b| *b > 1) {
                return Err(MessageError::Invalid("sendcmpct's announce field is neither 0 nor 1"));
            }
            NetworkMessage::SendCmpct(get(command, p)?)
        }
        "getblocktxn" => NetworkMessage::GetBlockTxn(get(command, p)?),
        "cmpctblock" => NetworkMessage::CmpctBlock(get(command, p)?),
        "blocktxn" => NetworkMessage::BlockTxn(get(command, p)?),
        _ => NetworkMessage::Unknown {
            command: CommandString::try_from(command.to_owned()).map_err(|_| MessageError::Command)?,
            payload,
        },
    }))
}

/// A message's payload, serialized.
pub fn payload(message: &NetworkMessage) -> Vec<u8> {
    let mut out = Vec::new();
    message.consensus_encode(&mut out).expect("writing to a Vec");
    out
}

/// A message to send: one of rust-bitcoin's, or a command and its payload already serialized
/// (a block as the kernel stored it).
#[derive(Debug)]
pub enum Outgoing {
    Message(NetworkMessage),
    Raw { command: &'static str, payload: Vec<u8> },
}

impl Outgoing {
    /// Its command and payload.
    pub fn parts(&self) -> (&str, std::borrow::Cow<'_, [u8]>) {
        match self {
            Self::Message(m) => (m.cmd(), payload(m).into()),
            Self::Raw { command, payload } => (command, payload.as_slice().into()),
        }
    }
}

/// A message framed for v1: magic, command, length, checksum, payload.
pub fn v1_frame(magic: [u8; 4], message: &NetworkMessage) -> Vec<u8> {
    v1_frame_parts(magic, message.cmd(), &payload(message))
}

/// A command and its payload framed for v1.
pub fn v1_frame_parts(magic: [u8; 4], name: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&magic);
    let mut command = [0u8; 12];
    command[..name.len()].copy_from_slice(name.as_bytes());
    out.extend_from_slice(&command);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&sha256d::Hash::hash(payload)[..4]);
    out.extend_from_slice(payload);
    out
}

/// A v1 header's command, with its NUL padding removed.
pub fn v1_command(bytes: &[u8; 12]) -> Result<String, MessageError> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(12);
    if bytes[end..].iter().any(|&b| b != 0) || !bytes[..end].iter().all(u8::is_ascii_graphic) {
        return Err(MessageError::Command);
    }
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

/// Whether a v1 payload matches its header's checksum.
pub fn v1_checksum_ok(payload: &[u8], checksum: [u8; 4]) -> bool {
    sha256d::Hash::hash(payload)[..4] == checksum
}

/// A message as a v2 packet's contents.
pub fn v2_contents(message: &NetworkMessage) -> Vec<u8> {
    v2_contents_parts(message.cmd(), &payload(message))
}

/// A command and its payload as a v2 packet's contents.
pub fn v2_contents_parts(command: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + payload.len());
    match V2_IDS.iter().position(|id| !id.is_empty() && *id == command) {
        Some(id) => out.push(id as u8),
        None => {
            out.push(0);
            let mut name = [0u8; 12];
            name[..command.len()].copy_from_slice(command.as_bytes());
            out.extend_from_slice(&name);
        }
    }
    out.extend_from_slice(payload);
    out
}

/// A v2 packet's contents as a message.
pub fn v2_decode(contents: &[u8]) -> Result<Message, MessageError> {
    let (&id, rest) = contents.split_first().ok_or(MessageError::Empty)?;
    let (command, payload) = match V2_IDS.get(id as usize) {
        Some(name) if id != 0 && !name.is_empty() => ((*name).to_owned(), rest),
        _ if id == 0 => {
            let name: &[u8; 12] = rest.get(..12).and_then(|n| n.try_into().ok()).ok_or(MessageError::Command)?;
            (v1_command(name)?, &rest[12..])
        }
        // An id this doesn't know: ignored, as Core ignores message types it doesn't know.
        _ => (format!("v2-{id}"), rest),
    };
    decode(&command, payload.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::p2p::message_blockdata::{GetBlocksMessage, GetHeadersMessage, Inventory};

    const NET_CPP: &str =
        include_str!("../../../../vendor/rust-bitcoinkernel/libbitcoinkernel-sys/bitcoin/src/net.cpp");

    #[test]
    fn short_ids_are_cores() {
        let start = NET_CPP.find("V2_MESSAGE_IDS = {").expect("Core's table");
        let table = &NET_CPP[start..start + NET_CPP[start..].find("};").unwrap()];
        let mut ids = Vec::new();
        for line in table.lines().skip(1) {
            let code = line.split("//").next().unwrap();
            for item in code.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                ids.push(item.to_owned());
            }
        }
        assert_eq!(ids.len(), V2_IDS.len());
        for (i, (core, ours)) in ids.iter().zip(V2_IDS).enumerate() {
            match core.strip_prefix("NetMsgType::") {
                Some(name) => assert_eq!(name.to_lowercase(), ours, "id {i}"),
                None => assert_eq!(ours, "", "id {i}"),
            }
        }
    }

    #[test]
    fn messages_round_trip_both_transports() {
        let messages = [
            NetworkMessage::Ping(7),
            NetworkMessage::Verack,
            NetworkMessage::SendHeaders,
            NetworkMessage::GetData(vec![Inventory::WitnessBlock(bitcoin::BlockHash::all_zeros())]),
            NetworkMessage::GetHeaders(GetHeadersMessage::new(vec![], bitcoin::BlockHash::all_zeros())),
            NetworkMessage::GetBlocks(GetBlocksMessage::new(vec![], bitcoin::BlockHash::all_zeros())),
            NetworkMessage::Headers(vec![
                bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Bitcoin).header,
            ]),
            NetworkMessage::WtxidRelay,
        ];
        for m in messages {
            let frame = v1_frame([1, 2, 3, 4], &m);
            let command = v1_command(frame[4..16].try_into().unwrap()).unwrap();
            assert!(v1_checksum_ok(&frame[24..], frame[20..24].try_into().unwrap()));
            let Message::Other(back) = decode(&command, frame[24..].to_vec()).unwrap() else { panic!() };
            assert_eq!(back, m);
            let Message::Other(back) = v2_decode(&v2_contents(&m)).unwrap() else { panic!() };
            assert_eq!(back, m);
        }
        // `verack` has no short id: the 12-byte command follows a 0.
        assert_eq!(v2_contents(&NetworkMessage::Verack)[0], 0);
        assert_eq!(v2_contents(&NetworkMessage::Ping(1))[0], 18);
    }

    #[test]
    fn a_raw_block_frames_as_the_message_would() {
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Bitcoin);
        let raw = Outgoing::Raw { command: "block", payload: bitcoin::consensus::serialize(&genesis) };
        let (command, payload) = raw.parts();
        let m = NetworkMessage::Block(genesis);
        assert_eq!(v1_frame_parts([1, 2, 3, 4], command, &payload), v1_frame([1, 2, 3, 4], &m));
        assert_eq!(v2_contents_parts(command, &payload), v2_contents(&m));
    }

    #[test]
    fn blocks_stay_serialized() {
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Bitcoin);
        let raw = bitcoin::consensus::serialize(&genesis);
        let Message::Block(back) = decode("block", raw.clone()).unwrap() else { panic!() };
        assert_eq!(back, raw);
        assert_eq!(block_hash(&raw).unwrap(), genesis.block_hash().to_byte_array());
        assert!(decode("block", vec![0; 80]).is_err());
    }
}
