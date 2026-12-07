//! One connection. Outbound: TCP, then BIP-324's encrypted transport when the peer advertises it
//! (falling back to v1 if it turns out not to speak it, as Core does). Inbound: v1 if the peer's
//! first bytes are a v1 `version` message's header, else BIP-324 as the responder (Core's
//! detection). Then the version handshake, pings, and messages to and from the
//! [manager](super::sync).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::p2p::ServiceFlags;
use bitcoin::p2p::address::Address;
use bitcoin::p2p::message::NetworkMessage;
use bitcoin::p2p::message_network::VersionMessage;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;

use super::message::{self, MAX_MESSAGE, Message, Outgoing};

/// The protocol version megarpc speaks: Core's `WTXID_RELAY_VERSION`, which every feature it
/// uses (headers announcements, `sendaddrv2`) predates.
pub const PROTOCOL_VERSION: u32 = 70016;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const PING_EVERY: Duration = Duration::from_secs(120);
/// Core's `TIMEOUT_INTERVAL`: a peer silent this long is gone.
const SILENCE_LIMIT: Duration = Duration::from_secs(20 * 60);

pub type PeerId = u64;

/// What a connection tells the manager.
#[derive(Debug)]
pub enum PeerEvent {
    /// The handshake is done.
    Ready {
        version: VersionMessage,
        v2: bool,
    },
    Message(Message),
    Closed {
        reason: String,
    },
}

/// What the manager (or the [server](super::server)) tells a connection.
#[derive(Debug)]
pub enum Command {
    Send(NetworkMessage),
    /// A message already serialized: a block as the kernel stored it.
    SendRaw {
        command: &'static str,
        payload: Vec<u8>,
    },
    Close,
}

/// How a connection starts.
pub enum Dial {
    /// To `addr`, over BIP-324 first if `v2`.
    Out { v2: bool },
    /// From a peer that connected to the node's listener.
    In(TcpStream),
}

/// What every connection of a network shares.
pub struct PeerSettings {
    pub magic: [u8; 4],
    pub user_agent: String,
    /// What the node serves, as its version message says.
    pub services: ServiceFlags,
    /// The active chain's height, which the version message reports.
    pub height: AtomicU64,
    /// The nonces of the node's outbound version messages: an inbound one carrying one of them
    /// is the node connected to itself.
    pub nonces: Mutex<HashSet<u64>>,
}

impl PeerSettings {
    pub fn new(magic: [u8; 4], user_agent: String, services: ServiceFlags, height: u64) -> Self {
        Self { magic, user_agent, services, height: height.into(), nonces: Mutex::new(HashSet::new()) }
    }
}

enum Reader {
    V1(BufReader<OwnedReadHalf>, [u8; 4]),
    V2(bip324::futures::ProtocolReader<BufReader<OwnedReadHalf>>),
}

impl Reader {
    async fn read(&mut self) -> Result<Message, String> {
        match self {
            Self::V1(r, magic) => {
                let mut header = [0u8; 24];
                r.read_exact(&mut header).await.map_err(|e| format!("reading: {e}"))?;
                if header[..4] != magic[..] {
                    return Err("a message for another network".to_owned());
                }
                let command =
                    message::v1_command(header[4..16].try_into().expect("12 bytes")).map_err(|e| e.to_string())?;
                let len = u32::from_le_bytes(header[16..20].try_into().expect("4 bytes")) as usize;
                if len > MAX_MESSAGE {
                    return Err(format!("a {len}-byte {command} message"));
                }
                let mut payload = vec![0u8; len];
                r.read_exact(&mut payload).await.map_err(|e| format!("reading: {e}"))?;
                if !message::v1_checksum_ok(&payload, header[20..24].try_into().expect("4 bytes")) {
                    return Err(format!("a {command} message with a bad checksum"));
                }
                message::decode(&command, payload).map_err(|e| e.to_string())
            }
            Self::V2(r) => loop {
                let packet = r.read().await.map_err(|e| format!("reading: {e}"))?;
                if matches!(packet.packet_type(), bip324::PacketType::Decoy) {
                    continue;
                }
                break message::v2_decode(packet.contents()).map_err(|e| e.to_string());
            },
        }
    }
}

enum Writer {
    V1(OwnedWriteHalf, [u8; 4]),
    V2(bip324::futures::ProtocolWriter<OwnedWriteHalf>),
}

impl Writer {
    async fn write(&mut self, m: &NetworkMessage) -> Result<(), String> {
        self.send(m.cmd(), &message::payload(m)).await
    }

    async fn write_outgoing(&mut self, m: &Outgoing) -> Result<(), String> {
        let (command, payload) = m.parts();
        self.send(command, &payload).await
    }

    async fn send(&mut self, command: &str, payload: &[u8]) -> Result<(), String> {
        match self {
            Self::V1(w, magic) => w
                .write_all(&message::v1_frame_parts(*magic, command, payload))
                .await
                .map_err(|e| format!("writing: {e}")),
            Self::V2(w) => w
                .write(&bip324::io::Payload::genuine(message::v2_contents_parts(command, payload)))
                .await
                .map_err(|e| format!("writing: {e}")),
        }
    }
}

async fn tcp(addr: SocketAddr) -> Result<TcpStream, String> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| "connecting timed out".to_owned())?
        .map_err(|e| format!("connecting: {e}"))?;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

/// Connects, over v2 if `v2` (and v1 if the peer turns out not to speak it).
async fn connect(addr: SocketAddr, magic: [u8; 4], v2: bool) -> Result<(Reader, Writer, bool), String> {
    if v2 {
        let (r, w) = tcp(addr).await?.into_split();
        let attempt = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            bip324::futures::Protocol::new(magic, bip324::Role::Initiator, None, None, BufReader::new(r), w),
        )
        .await;
        match attempt {
            Ok(Ok(protocol)) => {
                let (r, w) = protocol.into_split();
                return Ok((Reader::V2(r), Writer::V2(w), true));
            }
            Ok(Err(bip324::io::ProtocolError::Io(_, bip324::io::ProtocolFailureSuggestion::RetryV1))) => {}
            Ok(Err(e)) => return Err(format!("BIP-324 handshake: {e}")),
            Err(_) => return Err("BIP-324 handshake timed out".to_owned()),
        }
    }
    let (r, w) = tcp(addr).await?.into_split();
    Ok(v1(r, w, magic))
}

fn v1(r: OwnedReadHalf, w: OwnedWriteHalf, magic: [u8; 4]) -> (Reader, Writer, bool) {
    (Reader::V1(BufReader::with_capacity(1 << 16, r), magic), Writer::V1(w, magic), false)
}

/// Takes an inbound connection: v1 if it starts as a v1 `version` message does (the network's
/// magic, then the command), else a BIP-324 handshake as the responder.
async fn accept(stream: TcpStream, magic: [u8; 4]) -> Result<(Reader, Writer, bool), String> {
    stream.set_nodelay(true).ok();
    let mut v1_prefix = [0u8; 16];
    v1_prefix[..4].copy_from_slice(&magic);
    v1_prefix[4..11].copy_from_slice(b"version");
    let mut first = [0u8; 16];
    let peeked = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            let n = stream.peek(&mut first).await.map_err(|e| format!("reading: {e}"))?;
            if n == 0 {
                return Err("the connection closed".to_owned());
            }
            // A v2 initiator's first bytes differ from the prefix as soon as they can.
            if n == first.len() || first[..n] != v1_prefix[..n] {
                return Ok(n);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "the handshake timed out".to_owned())??;
    let (r, w) = stream.into_split();
    if peeked == first.len() && first == v1_prefix {
        return Ok(v1(r, w, magic));
    }
    let protocol = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        bip324::futures::Protocol::new(magic, bip324::Role::Responder, None, None, BufReader::new(r), w),
    )
    .await
    .map_err(|_| "BIP-324 handshake timed out".to_owned())?
    .map_err(|e| format!("BIP-324 handshake: {e}"))?;
    let (r, w) = protocol.into_split();
    Ok((Reader::V2(r), Writer::V2(w), true))
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn version(settings: &PeerSettings, addr: SocketAddr, nonce: u64) -> VersionMessage {
    VersionMessage {
        version: PROTOCOL_VERSION,
        // A pruned node's: the recent blocks (NODE_NETWORK_LIMITED), with witnesses.
        services: settings.services,
        timestamp: unix_now(),
        receiver: Address::new(&addr, ServiceFlags::NONE),
        sender: Address::new(&SocketAddr::from(([0, 0, 0, 0], 0)), ServiceFlags::NONE),
        nonce,
        user_agent: settings.user_agent.clone(),
        start_height: settings.height.load(Ordering::Relaxed).min(i32::MAX as u64) as i32,
        // Blocks only (Core's -blocksonly): no transactions are announced to it.
        relay: false,
    }
}

pub(crate) fn rand_nonce() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(unix_now() as u64);
    h.finish()
}

/// Runs a connection until it closes; the manager hears everything through `events`.
pub async fn run(
    id: PeerId,
    addr: SocketAddr,
    dial: Dial,
    settings: Arc<PeerSettings>,
    sending: Arc<AtomicUsize>,
    events: std::sync::mpsc::Sender<(PeerId, PeerEvent)>,
    commands: mpsc::UnboundedReceiver<Command>,
) {
    let nonce = rand_nonce();
    let outbound = matches!(dial, Dial::Out { .. });
    if outbound {
        settings.nonces.lock().expect("nonces").insert(nonce);
    }
    let reason = match session(id, addr, dial, nonce, &settings, &sending, &events, commands).await {
        Ok(()) => "closed".to_owned(),
        Err(e) => e,
    };
    if outbound {
        settings.nonces.lock().expect("nonces").remove(&nonce);
    }
    let _ = events.send((id, PeerEvent::Closed { reason }));
}

#[allow(clippy::too_many_arguments)]
async fn session(
    id: PeerId,
    addr: SocketAddr,
    dial: Dial,
    nonce: u64,
    settings: &PeerSettings,
    sending: &AtomicUsize,
    events: &std::sync::mpsc::Sender<(PeerId, PeerEvent)>,
    mut commands: mpsc::UnboundedReceiver<Command>,
) -> Result<(), String> {
    let inbound = matches!(dial, Dial::In(_));
    let (mut reader, mut writer, v2) = match dial {
        Dial::Out { v2 } => connect(addr, settings.magic, v2).await?,
        Dial::In(stream) => accept(stream, settings.magic).await?,
    };
    // The side that connected speaks first.
    if !inbound {
        writer.write(&NetworkMessage::Version(version(settings, addr, nonce))).await?;
    }
    let theirs = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut theirs: Option<VersionMessage> = None;
        loop {
            match reader.read().await? {
                Message::Other(NetworkMessage::Version(v)) if theirs.is_none() => {
                    if v.version < PROTOCOL_VERSION {
                        return Err(format!("protocol version {} is too old", v.version));
                    }
                    if inbound {
                        if settings.nonces.lock().expect("nonces").contains(&v.nonce) {
                            return Err("connected to itself".to_owned());
                        }
                        writer.write(&NetworkMessage::Version(version(settings, addr, nonce))).await?;
                    }
                    writer.write(&NetworkMessage::SendAddrV2).await?;
                    writer.write(&NetworkMessage::Verack).await?;
                    theirs = Some(v);
                }
                Message::Other(NetworkMessage::Verack) => match theirs.take() {
                    Some(v) => return Ok(v),
                    None => return Err("verack before version".to_owned()),
                },
                // What a peer may send between version and verack (BIP-339, BIP-155).
                Message::Other(NetworkMessage::WtxidRelay | NetworkMessage::SendAddrV2) => {}
                Message::Other(NetworkMessage::Unknown { .. }) => {}
                other => return Err(format!("{other:?} during the handshake")),
            }
        }
    })
    .await
    .map_err(|_| "the handshake timed out".to_owned())??;
    events.send((id, PeerEvent::Ready { version: theirs, v2 })).map_err(|_| "the manager stopped".to_owned())?;
    writer.write(&NetworkMessage::SendHeaders).await?;
    // As Core: willing to send version 2 compact blocks (BIP-152), without asking for new blocks
    // as them (the node keeps no mempool to rebuild them from).
    writer
        .write(&NetworkMessage::SendCmpct(bitcoin::p2p::message_compact_blocks::SendCmpct {
            send_compact: false,
            version: super::server::CMPCTBLOCKS_VERSION,
        }))
        .await?;
    // Addresses are asked of outbound peers only, as Core asks (an inbound one could be anyone
    // feeding the address book).
    if !inbound {
        writer.write(&NetworkMessage::GetAddr).await?;
    }

    // Reads run on their own task, so a slow write never stalls them (and a read is never
    // cancelled half way).
    let (incoming_tx, mut incoming) = mpsc::channel::<Result<Message, String>>(64);
    let reading = tokio::spawn(async move {
        loop {
            let m = reader.read().await;
            let failed = m.is_err();
            if incoming_tx.send(m).await.is_err() || failed {
                return;
            }
        }
    });
    let last_heard = AtomicU64::new(unix_now() as u64);
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    let result = loop {
        tokio::select! {
            m = incoming.recv() => {
                let m = match m {
                    Some(Ok(m)) => m,
                    Some(Err(e)) => break Err(e),
                    None => break Err("the connection closed".to_owned()),
                };
                last_heard.store(unix_now() as u64, Ordering::Relaxed);
                match m {
                    Message::Other(NetworkMessage::Ping(nonce)) => writer.write(&NetworkMessage::Pong(nonce)).await?,
                    Message::Other(NetworkMessage::Pong(_)) => {}
                    m => {
                        if events.send((id, PeerEvent::Message(m))).is_err() {
                            break Ok(());
                        }
                    }
                }
            }
            c = commands.recv() => match c {
                Some(Command::Send(m)) => writer.write(&m).await?,
                Some(Command::SendRaw { command, payload }) => {
                    let len = payload.len();
                    let written = writer.write_outgoing(&Outgoing::Raw { command, payload }).await;
                    sending.fetch_sub(len, Ordering::Relaxed);
                    written?;
                }
                Some(Command::Close) | None => break Ok(()),
            },
            _ = ping.tick() => {
                if unix_now() as u64 - last_heard.load(Ordering::Relaxed) > SILENCE_LIMIT.as_secs() {
                    break Err("silent too long".to_owned());
                }
                writer.write(&NetworkMessage::Ping(rand_nonce())).await?;
            }
        }
    };
    reading.abort();
    result
}
