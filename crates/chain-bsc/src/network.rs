//! BSC's devp2p network (reth-bsc v0.1.4-hotfix's `node/network/{handshake,upgrade_status,mod}.rs`,
//! MIT, which follow bsc's `eth/protocols/eth`): reth's eth protocol, with
//!
//! - bsc's `UpgradeStatus` after the `Status` handshake (from eth/67 bsc expects it, and drops a
//!   peer that doesn't send it);
//! - bsc's `NewBlock` packet: the block, its total difficulty, then its blobs' sidecars;
//! - block announcements kept: Parlia's validators gossip each block (`NewBlock` to some peers,
//!   `NewBlockHashes` to the rest), and the head source follows them ([`crate::head`]). reth's
//!   proof-of-stake mode would refuse them and drop the peer.
//!
//! megarpc announces nothing and keeps no pool (megarpc-node-core's `network`).

use std::borrow::Cow;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use alloy_consensus::Header;
use alloy_primitives::{B256, U128};
use alloy_rlp::{Decodable, Encodable, RlpDecodable, RlpEncodable};
use futures::{SinkExt, StreamExt};
use reth_eth_wire::errors::{EthHandshakeError, EthStreamError};
use reth_eth_wire::handshake::{EthRlpxHandshake, EthereumEthHandshake, UnauthEth};
use reth_eth_wire::{DisconnectReason, EthVersion, NewBlock, NewBlockPayload, UnifiedStatus};
use reth_ethereum_forks::ForkFilter;
use reth_ethereum_primitives::{BlockBody, TransactionSigned};
use reth_network::import::{BlockImport, BlockImportEvent, NewBlockEvent};
use reth_network_peers::PeerId;
use tokio::sync::mpsc;

use crate::primitives::{BscBlobSidecar, BscBlock, BscBlockBody, BscPrimitives};

const UPGRADE_STATUS: u8 = 0x0b;

/// bsc's `UpgradeStatus`: `0x0b` then `[[disable_peer_tx_broadcast]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpgradeStatus {
    pub disable_peer_tx_broadcast: bool,
}

impl UpgradeStatus {
    pub fn encode(&self) -> bytes::Bytes {
        let mut out = bytes::BytesMut::new();
        UPGRADE_STATUS.encode(&mut out);
        let flag = vec![self.disable_peer_tx_broadcast];
        let extension = vec![flag];
        extension.encode(&mut out);
        out.freeze()
    }

    pub fn decode(mut buf: &[u8]) -> alloy_rlp::Result<Self> {
        if u8::decode(&mut buf)? != UPGRADE_STATUS {
            return Err(alloy_rlp::Error::Custom("not an UpgradeStatus"));
        }
        // `[ext]`, where an extension is `[flag]` or empty (`0x80`).
        let header = alloy_rlp::Header::decode(&mut buf)?;
        if !header.list || buf.is_empty() {
            return Err(alloy_rlp::Error::Custom("Invalid extension length"));
        }
        let disable_peer_tx_broadcast = if buf[0] == alloy_rlp::EMPTY_STRING_CODE {
            false
        } else {
            let flags = <Vec<bool>>::decode(&mut buf)?;
            match flags.as_slice() {
                [flag] => *flag,
                _ => return Err(alloy_rlp::Error::Custom("Invalid bool length")),
            }
        };
        Ok(Self { disable_peer_tx_broadcast })
    }
}

/// reth's eth handshake, then bsc's `UpgradeStatus` both ways (from eth/67).
#[derive(Debug, Default)]
pub struct BscHandshake;

impl BscHandshake {
    async fn upgrade_status(unauth: &mut dyn UnauthEth, status: UnifiedStatus) -> Result<UnifiedStatus, EthStreamError> {
        if status.version <= EthVersion::Eth66 {
            return Ok(status);
        }
        unauth.start_send_unpin(UpgradeStatus { disable_peer_tx_broadcast: false }.encode())?;
        let reply = match unauth.next().await {
            Some(Ok(reply)) => reply,
            Some(Err(e)) => return Err(e.into()),
            None => {
                unauth.disconnect(DisconnectReason::DisconnectRequested).await?;
                return Err(EthStreamError::EthHandshakeError(EthHandshakeError::NoResponse));
            }
        };
        if UpgradeStatus::decode(&reply).is_err() {
            // (not a bsc peer)
            unauth.disconnect(DisconnectReason::DisconnectRequested).await?;
            return Err(EthStreamError::EthHandshakeError(EthHandshakeError::NoResponse));
        }
        Ok(status)
    }
}

impl EthRlpxHandshake for BscHandshake {
    fn handshake<'a>(
        &'a self,
        unauth: &'a mut dyn UnauthEth,
        status: UnifiedStatus,
        fork_filter: ForkFilter,
        timeout_limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<UnifiedStatus, EthStreamError>> + 'a + Send>> {
        Box::pin(async move {
            let handshake = async {
                let negotiated = EthereumEthHandshake(unauth).eth_handshake(status, fork_filter).await?;
                Self::upgrade_status(unauth, negotiated).await
            };
            tokio::time::timeout(timeout_limit, handshake).await.map_err(|_| EthStreamError::StreamTimeout)?
        })
    }
}

/// bsc's `NewBlock`: the block (sidecars outside it), its total difficulty, the sidecars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BscNewBlock(pub NewBlock<BscBlock>);

// (owned `Cow`s: the RLP derive decodes vectors, not slices)
#[allow(clippy::owned_cow)]
#[derive(RlpEncodable, RlpDecodable)]
#[rlp(trailing)]
struct BlockRlp<'a> {
    header: Cow<'a, Header>,
    transactions: Cow<'a, Vec<TransactionSigned>>,
    ommers: Cow<'a, Vec<Header>>,
    withdrawals: Option<Cow<'a, alloy_eips::eip4895::Withdrawals>>,
}

// (owned `Cow`s: the RLP derive decodes vectors, not slices)
#[allow(clippy::owned_cow)]
#[derive(RlpEncodable, RlpDecodable)]
#[rlp(trailing)]
struct NewBlockRlp<'a> {
    block: BlockRlp<'a>,
    td: U128,
    sidecars: Option<Cow<'a, Vec<BscBlobSidecar>>>,
}

impl<'a> From<&'a BscNewBlock> for NewBlockRlp<'a> {
    fn from(value: &'a BscNewBlock) -> Self {
        let NewBlock { block: BscBlock { header, body }, td } = &value.0;
        Self {
            block: BlockRlp {
                header: Cow::Borrowed(header),
                transactions: Cow::Borrowed(&body.inner.transactions),
                ommers: Cow::Borrowed(&body.inner.ommers),
                withdrawals: body.inner.withdrawals.as_ref().map(Cow::Borrowed),
            },
            td: *td,
            sidecars: body.sidecars.as_ref().map(Cow::Borrowed),
        }
    }
}

impl Encodable for BscNewBlock {
    fn encode(&self, out: &mut dyn bytes::BufMut) {
        NewBlockRlp::from(self).encode(out);
    }

    fn length(&self) -> usize {
        NewBlockRlp::from(self).length()
    }
}

impl Decodable for BscNewBlock {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let NewBlockRlp { block: BlockRlp { header, transactions, ommers, withdrawals }, td, sidecars } =
            NewBlockRlp::decode(buf)?;
        let body = BscBlockBody {
            inner: BlockBody {
                transactions: transactions.into_owned(),
                ommers: ommers.into_owned(),
                withdrawals: withdrawals.map(Cow::into_owned),
            },
            sidecars: sidecars.map(Cow::into_owned),
        };
        Ok(Self(NewBlock { block: BscBlock { header: header.into_owned(), body }, td }))
    }
}

impl NewBlockPayload for BscNewBlock {
    type Block = BscBlock;

    fn block(&self) -> &BscBlock {
        &self.0.block
    }
}

pub type BscNetworkPrimitives =
    reth_eth_wire::BasicNetworkPrimitives<BscPrimitives, alloy_consensus::transaction::PooledTransaction, BscNewBlock>;

/// A block a peer announced: its hash and number, and the block when the peer sent it.
#[derive(Debug, Clone)]
pub struct Announcement {
    pub peer: PeerId,
    pub hash: B256,
    pub number: u64,
    pub block: Option<Arc<BscNewBlock>>,
}

/// Passes peers' block announcements to the head source (importing nothing itself: the engine
/// syncs the blocks the head source chooses).
#[derive(Debug)]
pub struct Announcements {
    to_head: mpsc::UnboundedSender<Announcement>,
}

impl Announcements {
    pub fn new(to_head: mpsc::UnboundedSender<Announcement>) -> Self {
        Self { to_head }
    }
}

impl BlockImport<BscNewBlock> for Announcements {
    fn on_new_block(&mut self, peer: PeerId, incoming: NewBlockEvent<BscNewBlock>) {
        match incoming {
            NewBlockEvent::Block(message) => {
                let number = message.block.0.block.header.number;
                let _ = self.to_head.send(Announcement { peer, hash: message.hash, number, block: Some(message.block) });
            }
            NewBlockEvent::Hashes(hashes) => {
                for announced in hashes.0 {
                    let _ = self.to_head.send(Announcement {
                        peer,
                        hash: announced.hash,
                        number: announced.number,
                        block: None,
                    });
                }
            }
        }
    }

    fn poll(&mut self, _cx: &mut Context<'_>) -> Poll<BlockImportEvent<BscNewBlock>> {
        Poll::Pending
    }
}

/// A shareable slot for the announcements' sender, which the network builder takes.
pub type AnnouncementSink = Arc<std::sync::Mutex<Option<mpsc::UnboundedSender<Announcement>>>>;

#[cfg(test)]
mod tests {
    use super::*;

    /// reth-bsc's captures of bsc peers' messages.
    #[test]
    fn upgrade_statuses_decode() {
        for (raw, disable) in [("0bc180", false), ("0bc2c180", false), ("0bc2c101", true)] {
            let raw = alloy_primitives::hex::decode(raw).unwrap();
            assert_eq!(UpgradeStatus::decode(&raw).unwrap().disable_peer_tx_broadcast, disable, "{raw:x?}");
        }
        let ours = UpgradeStatus { disable_peer_tx_broadcast: false }.encode();
        assert_eq!(&ours[..], &alloy_primitives::hex::decode("0bc2c180").unwrap()[..]);
        assert!(!UpgradeStatus::decode(&ours).unwrap().disable_peer_tx_broadcast);
    }

    #[test]
    fn new_blocks_round_trip() {
        let block = BscNewBlock(NewBlock { block: BscBlock::default(), td: U128::from(12_345) });
        let mut buf = Vec::new();
        block.encode(&mut buf);
        assert_eq!(buf.len(), block.length());
        assert_eq!(BscNewBlock::decode(&mut buf.as_slice()).unwrap(), block);
    }
}
