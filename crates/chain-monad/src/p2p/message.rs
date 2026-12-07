//! MonadBFT's application messages as the follower sends and receives them: monad-state's
//! `MonadMessage` (inbound) and `VerifiedMonadMessage` (outbound) from monad-bft v0.16.7
//! (GPL-3.0-or-later), with the follower's types. On the wire a message is an RLP list of the
//! protocol version, a type byte and the message: 1 consensus, 2 blocksync request, 3 blocksync
//! response, 4 forwarded transactions, 5 statesync.

use alloy_rlp::{Decodable, Encodable, Header, encode_list};
use bytes::Bytes;
use monad_blocksync::messages::message::{BlockSyncRequestMessage, BlockSyncResponseMessage};
use monad_bls::BlsSignatureCollection;
use monad_consensus::messages::consensus_message::ConsensusMessage;
use monad_consensus::validation::signing::{Unvalidated, Unverified};
use monad_crypto::certificate_signature::CertificateSignaturePubKey;
use monad_eth_types::EthExecutionProtocol;
use monad_executor_glue::{
    BlockSyncEvent, ConsensusEvent, MempoolEvent, Message, MonadEvent, StateSyncEvent, StateSyncNetworkMessage,
};
use monad_secp::SecpSignature;
use monad_types::{LimitedVec, MAX_FORWARDED_TXS_PER_MESSAGE, MonadVersion, NodeId};

/// Node signatures (secp256k1).
pub type St = SecpSignature;
/// Quorum certificates' signatures (BLS, aggregated).
pub type Sct = BlsSignatureCollection<CertificateSignaturePubKey<St>>;
/// Ethereum execution.
pub type Ept = EthExecutionProtocol;
pub type PubKey = CertificateSignaturePubKey<St>;
pub type Event = MonadEvent<St, Sct, Ept>;
pub type Consensus = Unverified<St, Unvalidated<ConsensusMessage<St, Sct, Ept>>>;

const CONSENSUS: u8 = 1;
const BLOCKSYNC_REQUEST: u8 = 2;
const BLOCKSYNC_RESPONSE: u8 = 3;
const FORWARDED_TX: u8 = 4;
const STATESYNC: u8 = 5;

/// A message from a peer. Its variants are moved whole into monad-bft's events, as monad-state's
/// `MonadMessage`, so the large ones aren't boxed.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Inbound {
    Consensus(Consensus),
    BlockSyncRequest(BlockSyncRequestMessage),
    BlockSyncResponse(BlockSyncResponseMessage<St, Sct, Ept>),
    ForwardedTx(LimitedVec<Bytes, MAX_FORWARDED_TXS_PER_MESSAGE>),
    StateSync(StateSyncNetworkMessage),
}

impl Decodable for Inbound {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut payload = Header::decode_bytes(buf, true)?;
        let _version = MonadVersion::decode(&mut payload)?;
        let message = match u8::decode(&mut payload)? {
            CONSENSUS => Self::Consensus(Consensus::decode(&mut payload)?),
            BLOCKSYNC_REQUEST => Self::BlockSyncRequest(BlockSyncRequestMessage::decode(&mut payload)?),
            BLOCKSYNC_RESPONSE => Self::BlockSyncResponse(BlockSyncResponseMessage::decode(&mut payload)?),
            FORWARDED_TX => Self::ForwardedTx(LimitedVec::decode(&mut payload)?),
            STATESYNC => Self::StateSync(StateSyncNetworkMessage::decode(&mut payload)?),
            _ => return Err(alloy_rlp::Error::Custom("failed to decode unknown MonadMessage")),
        };
        if !payload.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        Ok(message)
    }
}

impl Message for Inbound {
    type NodeIdPubKey = PubKey;
    type Event = Event;

    fn event(self, from: NodeId<PubKey>) -> Event {
        match self {
            Self::Consensus(message) => {
                MonadEvent::ConsensusEvent(ConsensusEvent::Message { sender: from, unverified_message: message })
            }
            Self::BlockSyncRequest(request) => {
                MonadEvent::BlockSyncEvent(BlockSyncEvent::Request { sender: from, request })
            }
            Self::BlockSyncResponse(response) => {
                MonadEvent::BlockSyncEvent(BlockSyncEvent::Response { sender: from, response })
            }
            Self::ForwardedTx(txs) => MonadEvent::MempoolEvent(MempoolEvent::ForwardedTxs { sender: from, txs }),
            Self::StateSync(message) => MonadEvent::StateSyncEvent(StateSyncEvent::Inbound(from, message)),
        }
    }
}

/// A message the follower sends: it only asks for blocks.
#[derive(Clone, Debug)]
pub enum Outbound {
    BlockSyncRequest(BlockSyncRequestMessage),
}

impl Encodable for Outbound {
    fn encode(&self, out: &mut dyn bytes::BufMut) {
        let version = MonadVersion::version();
        match self {
            Self::BlockSyncRequest(request) => {
                let fields: [&dyn Encodable; 3] = [&version, &BLOCKSYNC_REQUEST, request];
                encode_list::<_, dyn Encodable>(&fields, out);
            }
        }
    }

    fn length(&self) -> usize {
        let version = MonadVersion::version();
        match self {
            Self::BlockSyncRequest(request) => {
                let fields: Vec<&dyn Encodable> = vec![&version, &BLOCKSYNC_REQUEST, request];
                Encodable::length(&fields)
            }
        }
    }
}

impl From<Outbound> for Inbound {
    fn from(message: Outbound) -> Self {
        match message {
            Outbound::BlockSyncRequest(request) => Self::BlockSyncRequest(request),
        }
    }
}

#[cfg(test)]
mod tests {
    use monad_consensus_types::payload::ConsensusBlockBodyId;
    use monad_types::Hash;

    use super::*;

    #[test]
    fn requests_round_trip() {
        let request = BlockSyncRequestMessage::Payload(ConsensusBlockBodyId(Hash([7; 32])));
        let mut bytes = Vec::new();
        Outbound::BlockSyncRequest(request).encode(&mut bytes);
        let Inbound::BlockSyncRequest(decoded) = Inbound::decode(&mut bytes.as_slice()).unwrap() else {
            panic!("not a request")
        };
        assert_eq!(decoded, request);
    }
}
