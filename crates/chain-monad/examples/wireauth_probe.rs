//! Opens monad-bft's authenticated UDP sessions (`Noise_IKpsk2_secp256k1_AEGIS128L_BLAKE3`) with
//! the mainnet bootstrap peers over a plain UDP socket, without RaptorCast or the dataplane, and
//! reports which answer.
//!
//!   cargo run --example wireauth_probe -- [local-port] [seconds]

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use eyre::{Result, eyre};
use monad_node_config::MonadNodeConfig;
use monad_wireauth::messages::{ControlPacket, Packet};
use monad_wireauth::{API, Config, DEFAULT_METRICS, StdContext};

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().map(|s| s.parse()).transpose()?.unwrap_or(38001);
    let seconds: u64 = args.next().map(|s| s.parse()).transpose()?.unwrap_or(15);

    // The bootstrap peers, from the published mainnet configuration (placeholders filled with
    // anything: only the peer list is read).
    let text = megarpc_chain_monad::p2p::router::MAINNET_FULL_NODE
        .replace("<NODE_NAME>", "probe")
        .replace("<IP>:<PORT>", "127.0.0.1:8000")
        .replace("<NAME_RECORD_SIG>", &"00".repeat(65));
    let config: MonadNodeConfig = toml::from_str(&text).map_err(|e| eyre!("{e}"))?;

    let mut secret = [0u8; 32];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut secret)?;
    let key = monad_secp::KeyPair::from_bytes(&mut secret).map_err(|e| eyre!("{e:?}"))?;
    let mut api = API::new(DEFAULT_METRICS, Config::default(), key, StdContext::new());
    let socket = UdpSocket::bind(("0.0.0.0", port))?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;

    let mut peers = Vec::new();
    for peer in &config.bootstrap.peers {
        let Some(ip) = peer.ip() else { continue };
        let auth: SocketAddr = (ip, peer.auth_port.get()).into();
        peers.push((auth, peer.secp256k1_pubkey));
        if let Err(e) = api.connect(peer.secp256k1_pubkey, auth, 2) {
            println!("connect {auth}: {e:?}");
        }
    }
    let flush = |api: &mut API<StdContext>, socket: &UdpSocket| -> Result<()> {
        while let Some((to, packet)) = api.next_packet() {
            println!("-> {to} {} bytes (type {})", packet.len(), packet[0]);
            socket.send_to(&packet, to)?;
        }
        Ok(())
    };
    flush(&mut api, &socket)?;

    let start = Instant::now();
    let mut buf = vec![0u8; 2048];
    while start.elapsed() < Duration::from_secs(seconds) {
        api.tick();
        match socket.recv_from(&mut buf) {
            Ok((len, from)) => {
                println!("<- {from} {len} bytes (type {})", buf[0]);
                match Packet::try_from(&mut buf[..len]) {
                    Ok(Packet::Control(control)) => {
                        let kind = match &control {
                            ControlPacket::HandshakeInitiation(_) => "handshake initiation",
                            ControlPacket::HandshakeResponse(_) => "handshake response",
                            ControlPacket::CookieReply(_) => "cookie reply",
                            ControlPacket::Keepalive(_) => "keepalive",
                        };
                        let result = api.dispatch_control(control, from);
                        println!("   {kind}: {result:?}");
                    }
                    Ok(Packet::Data(_)) => println!("   data"),
                    Err(e) => println!("   unparsed: {e:?}"),
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.into()),
        }
        flush(&mut api, &socket)?;
    }
    for (addr, pubkey) in peers {
        println!("{addr}: connected {}", api.is_connected_public_key(&pubkey));
    }
    Ok(())
}
