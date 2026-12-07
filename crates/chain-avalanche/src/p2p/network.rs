//! Connections to Avalanche nodes (`network/peer`): TLS 1.3 with both sides' staking
//! certificates (no chain of trust: a peer is its certificate's node id), messages framed by a
//! 4-byte length (a zstd-compressed message is a `Message` holding another's bytes), and the
//! handshake: each side sends its `Handshake` (network, time, version, its signed IP), answers
//! the other's with a `PeerList`, and is connected once it has the other's. Peers' lists name the
//! validators to connect to next. megarpc connects out only; it serves no requests.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eyre::{WrapErr, bail, eyre};
use prost::Message as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use super::identity::{Identity, NodeId, node_id, node_id_string};
use super::proto::{self, Body};

/// The most bytes a message may have (`constants.DefaultMaxMessageSize`).
pub const MAX_MESSAGE: u32 = 2 * 1024 * 1024;

/// The client megarpc introduces itself as: peers drop versions older than their minimum
/// compatible one (1.15.0 for 1.15.3).
pub const CLIENT: (&str, u32, u32, u32) = ("avalanchego", 1, 15, 3);

/// An empty bloom filter of known peers (`bloom.EmptyFilter` marshalled: one hash, a zero seed, one
/// empty entry). A missing filter doesn't parse, and a peer closes the connection over it.
pub fn empty_filter() -> proto::BloomFilter {
    let mut filter = vec![1u8];
    filter.extend_from_slice(&[0u8; 8]);
    filter.push(0);
    proto::BloomFilter { filter, salt: Vec::new() }
}

/// How long a request may take (`deadline` is in nanoseconds).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Accepts any server certificate: an Avalanche node is its certificate's id. The handshake's
/// signature is still checked against the certificate's key.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The TLS client config: TLS 1.3, the node's certificate, any peer's.
fn tls_config(identity: &Identity) -> eyre::Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_client_auth_cert(
            vec![CertificateDer::from(identity.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_pkcs8.clone())),
        )?;
    Ok(Arc::new(config))
}

/// Encodes a message (uncompressed).
pub fn encode(body: Body) -> Vec<u8> {
    proto::Message { body: Some(body) }.encode_to_vec()
}

/// Decodes a message, decompressing it if it is.
pub fn decode(bytes: &[u8]) -> eyre::Result<Option<Body>> {
    let message = proto::Message::decode(bytes)?;
    match message.body {
        Some(Body::CompressedZstd(compressed)) => {
            let inner = zstd::bulk::decompress(&compressed, MAX_MESSAGE as usize)?;
            let inner = proto::Message::decode(inner.as_slice())?;
            if matches!(inner.body, Some(Body::CompressedZstd(_))) {
                bail!("a compressed message inside a compressed message");
            }
            Ok(inner.body)
        }
        other => Ok(other),
    }
}

/// A request's id, for its response.
fn request_id(body: &Body) -> Option<u32> {
    Some(match body {
        Body::AcceptedFrontier(m) => m.request_id,
        Body::Accepted(m) => m.request_id,
        Body::Ancestors(m) => m.request_id,
        Body::Put(m) => m.request_id,
        Body::Chits(m) => m.request_id,
        Body::AppResponse(m) => m.request_id,
        Body::AppError(m) => m.request_id,
        _ => return None,
    })
}

/// A connected peer.
#[derive(Debug)]
pub struct Peer {
    pub node_id: NodeId,
    pub addr: SocketAddr,
    pub version: String,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    pending: Mutex<HashMap<u32, oneshot::Sender<Body>>>,
    next_request: AtomicU32,
}

impl Peer {
    /// Sends a request built with a fresh request id, and waits for its response.
    pub async fn request(&self, build: impl FnOnce(u32) -> Body) -> eyre::Result<Body> {
        let id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id, tx);
        self.tx.send(encode(build(id))).map_err(|_| eyre!("{} disconnected", node_id_string(&self.node_id)))?;
        let response = tokio::time::timeout(REQUEST_TIMEOUT, rx).await;
        self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
        match response {
            Ok(Ok(body)) => Ok(body),
            Ok(Err(_)) => Err(eyre!("{} disconnected", node_id_string(&self.node_id))),
            Err(_) => Err(eyre!("{} didn't answer in time", node_id_string(&self.node_id))),
        }
    }

    pub fn is_connected(&self) -> bool {
        !self.tx.is_closed()
    }
}

/// The network's peers and the addresses heard of.
#[derive(Debug)]
pub struct Network {
    identity: Arc<Identity>,
    network_id: u32,
    upgrade_time: u64,
    tls: Arc<rustls::ClientConfig>,
    peers: Mutex<HashMap<NodeId, Arc<Peer>>>,
    known: Mutex<HashMap<NodeId, SocketAddr>>,
    dialing: Mutex<std::collections::HashSet<NodeId>>,
}

impl Network {
    pub fn new(identity: Arc<Identity>, network_id: u32, upgrade_time: u64) -> eyre::Result<Arc<Self>> {
        let tls = tls_config(&identity)?;
        Ok(Arc::new(Self {
            identity,
            network_id,
            upgrade_time,
            tls,
            peers: Mutex::default(),
            known: Mutex::default(),
            dialing: Mutex::default(),
        }))
    }

    /// Adds addresses to dial (bootstrappers, or peers' lists).
    pub fn add_known(&self, nodes: impl IntoIterator<Item = (NodeId, SocketAddr)>) {
        let mut known = self.known.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (id, addr) in nodes {
            if id != self.identity.node_id {
                known.insert(id, addr);
            }
        }
    }

    /// The connected peers.
    pub fn peers(&self) -> Vec<Arc<Peer>> {
        let mut peers = self.peers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        peers.retain(|_, p| p.is_connected());
        peers.values().cloned().collect()
    }

    pub fn peer(&self, id: &NodeId) -> Option<Arc<Peer>> {
        self.peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .filter(|p| p.is_connected())
            .cloned()
    }

    /// Keeps dialing known nodes the network isn't connected to, preferring `wanted` (the
    /// validators), up to `max` peers, and asks peers for theirs while short of `max`.
    pub async fn maintain(self: Arc<Self>, max: usize, wanted: impl Fn(&NodeId) -> bool + Send + Sync + 'static) {
        let mut round = 0u64;
        loop {
            round += 1;
            let connected = self.peers();
            if connected.len() < max && round % 5 == 1 {
                let ask = encode(Body::GetPeerList(proto::GetPeerList {
                    known_peers: Some(empty_filter()),
                    all_subnets: false,
                }));
                for peer in &connected {
                    let _ = peer.tx.send(ask.clone());
                }
            }
            if connected.len() < max {
                let candidates: Vec<(NodeId, SocketAddr)> = {
                    let known = self.known.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let dialing = self.dialing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut c: Vec<_> = known
                        .iter()
                        .filter(|(id, _)| !connected.iter().any(|p| &p.node_id == *id) && !dialing.contains(*id))
                        .map(|(id, addr)| (*id, *addr))
                        .collect();
                    c.sort_by_key(|(id, _)| !wanted(id));
                    c.truncate((max - connected.len()).min(32));
                    c
                };
                for (id, addr) in candidates {
                    self.dialing.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id);
                    let network = self.clone();
                    tokio::spawn(async move {
                        if let Err(e) = network.clone().connect(addr).await {
                            tracing::trace!(peer = %node_id_string(&id), %addr, error = %format!("{e:#}"), "connection ended");
                        }
                        network.dialing.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
                    });
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// The handshake megarpc sends: its IP as the peer sees the connection (it doesn't listen;
    /// non-validators' IPs aren't gossiped), signed now.
    fn handshake(&self, local: SocketAddr) -> Body {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        let ip: IpAddr = local.ip();
        let port = 9651;
        let (tls_sig, bls_sig) = self.identity.sign_ip(ip, port, now);
        let ip16 = match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        Body::Handshake(proto::Handshake {
            network_id: self.network_id,
            my_time: now,
            ip_addr: ip16,
            ip_port: u32::from(port),
            upgrade_time: self.upgrade_time,
            ip_signing_time: now,
            ip_node_id_sig: tls_sig,
            tracked_subnets: Vec::new(),
            client: Some(proto::Client {
                name: CLIENT.0.to_owned(),
                major: CLIENT.1,
                minor: CLIENT.2,
                patch: CLIENT.3,
            }),
            supported_acps: Vec::new(),
            objected_acps: Vec::new(),
            known_peers: Some(empty_filter()),
            ip_bls_sig: bls_sig,
            all_subnets: false,
        })
    }

    /// Connects to `addr`, handshakes, and runs the connection until it closes.
    pub async fn connect(self: Arc<Self>, addr: SocketAddr) -> eyre::Result<()> {
        let tcp = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(addr)).await??;
        tcp.set_nodelay(true)?;
        let local = tcp.local_addr()?;
        let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
        let name = ServerName::IpAddress(addr.ip().into());
        let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp)).await??;
        let cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or_else(|| eyre!("{addr} sent no certificate"))?
            .to_vec();
        let id = node_id(&cert);
        let (mut reader, mut writer) = tokio::io::split(tls);

        // Writer: frames out.
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tx.send(encode(self.handshake(local))).ok();
        let writer_task = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                let len = (frame.len() as u32).to_be_bytes();
                if writer.write_all(&len).await.is_err() || writer.write_all(&frame).await.is_err() {
                    break;
                }
            }
        });

        let mut peer: Option<Arc<Peer>> = None;
        let mut got_handshake = false;
        let mut version = String::new();
        let result: eyre::Result<()> = async {
            loop {
                let mut len = [0u8; 4];
                reader.read_exact(&mut len).await?;
                let len = u32::from_be_bytes(len);
                if len > MAX_MESSAGE {
                    bail!("{len}-byte message");
                }
                let mut frame = vec![0u8; len as usize];
                reader.read_exact(&mut frame).await?;
                let Some(body) = decode(&frame).wrap_err("decoding a message")? else { continue };
                match body {
                    Body::Handshake(h) => {
                        if h.network_id != self.network_id {
                            bail!("network {} (not {})", h.network_id, self.network_id);
                        }
                        if let Some(c) = &h.client {
                            version = format!("{}/{}.{}.{}", c.name, c.major, c.minor, c.patch);
                        }
                        got_handshake = true;
                        // Answer with our (empty) list, which completes the peer's side.
                        tx.send(encode(Body::PeerList(proto::PeerList::default()))).ok();
                    }
                    Body::PeerList(list) => {
                        let mut nodes = Vec::new();
                        for claimed in list.claimed_ip_ports {
                            // `netip.Addr.AsSlice`: 4 bytes for IPv4, 16 for IPv6.
                            let ip = match claimed.ip_addr.len() {
                                4 => IpAddr::V4(std::net::Ipv4Addr::from(
                                    <[u8; 4]>::try_from(claimed.ip_addr.as_slice()).expect("4 bytes"),
                                )),
                                16 => {
                                    let v6 = std::net::Ipv6Addr::from(
                                        <[u8; 16]>::try_from(claimed.ip_addr.as_slice()).expect("16 bytes"),
                                    );
                                    v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
                                }
                                _ => continue,
                            };
                            let Ok(port) = u16::try_from(claimed.ip_port) else { continue };
                            nodes.push((node_id(&claimed.x509_certificate), SocketAddr::new(ip, port)));
                        }
                        self.add_known(nodes);
                        if got_handshake && peer.is_none() {
                            let p = Arc::new(Peer {
                                node_id: id,
                                addr,
                                version: version.clone(),
                                tx: tx.clone(),
                                pending: Mutex::default(),
                                next_request: AtomicU32::new(1),
                            });
                            self.peers.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id, p.clone());
                            tracing::debug!(peer = %node_id_string(&id), %addr, version = %p.version, "connected");
                            peer = Some(p);
                        }
                    }
                    Body::Ping(_) => {
                        tx.send(encode(Body::Pong(proto::Pong::default()))).ok();
                    }
                    Body::GetPeerList(_) => {
                        tx.send(encode(Body::PeerList(proto::PeerList::default()))).ok();
                    }
                    other => {
                        if let (Some(p), Some(rid)) = (&peer, request_id(&other)) {
                            let waiting =
                                p.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&rid);
                            if let Some(waiting) = waiting {
                                let _ = waiting.send(other);
                            }
                        }
                    }
                }
            }
        }
        .await;
        writer_task.abort();
        if let Some(p) = peer {
            let mut peers = self.peers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if peers.get(&id).is_some_and(|q| Arc::ptr_eq(q, &p)) {
                peers.remove(&id);
            }
        }
        result
    }
}
