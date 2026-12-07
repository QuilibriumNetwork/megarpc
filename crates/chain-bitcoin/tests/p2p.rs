//! megarpc's P2P client syncing a chain from a peer: a minimal regtest peer (v1 transport)
//! serves a chain mined here; megarpc's manager connects to it as its only bootnode, syncs the
//! headers, downloads the blocks for Core's kernel, and the follower indexes them. Then the other
//! way: peers connecting to megarpc's node, over v1 and BIP-324, get what a pruned node serves.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::{B256, U256};
use bitcoin::hashes::Hash;
use bitcoin::p2p::ServiceFlags;
use bitcoin::p2p::address::Address;
use bitcoin::p2p::message::NetworkMessage;
use bitcoin::p2p::message_blockdata::{GetBlocksMessage, GetHeadersMessage, Inventory};
use bitcoin::p2p::message_network::VersionMessage;
use bitcoin::{Block, BlockHash, OutPoint};
use common::*;
use megarpc_chain_bitcoin::kernel::{Kernel, KernelSettings, Processed};
use megarpc_chain_bitcoin::p2p::message::{self, Message};
use megarpc_chain_bitcoin::{Follower, Network, P2p, P2pSettings};
use megarpc_index::{HoldingsConfig, HoldingsPipeline};
use megarpc_store::HoldingsStore;
use megarpc_types::{AccountId, AssetId, ChainId};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];

async fn read(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Option<Message> {
    let mut header = [0u8; 24];
    r.read_exact(&mut header).await.ok()?;
    let command = message::v1_command(header[4..16].try_into().unwrap()).ok()?;
    let len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await.ok()?;
    message::decode(&command, payload).ok()
}

/// A peer that serves `chain` (genesis first) and nothing else.
async fn serve(stream: TcpStream, chain: Arc<Vec<Block>>) {
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    let send = |m: NetworkMessage| message::v1_frame(MAGIC, &m);
    while let Some(m) = read(&mut r).await {
        let Message::Other(m) = m else { continue };
        let replies: Vec<NetworkMessage> = match m {
            NetworkMessage::Version(_) => {
                let addr = Address::new(&"127.0.0.1:0".parse().unwrap(), ServiceFlags::NONE);
                vec![
                    NetworkMessage::Version(VersionMessage {
                        version: 70016,
                        services: ServiceFlags::NETWORK | ServiceFlags::WITNESS,
                        timestamp: 0,
                        receiver: addr.clone(),
                        sender: addr,
                        nonce: 1,
                        user_agent: "/test-peer/".to_owned(),
                        start_height: chain.len() as i32 - 1,
                        relay: false,
                    }),
                    NetworkMessage::Verack,
                ]
            }
            NetworkMessage::GetHeaders(g) => {
                let start =
                    g.locator_hashes.iter().find_map(|h| chain.iter().position(|b| b.block_hash() == *h)).unwrap_or(0);
                vec![NetworkMessage::Headers(chain.iter().skip(start + 1).take(2000).map(|b| b.header).collect())]
            }
            NetworkMessage::GetData(inv) => inv
                .iter()
                .filter_map(|i| match i {
                    Inventory::WitnessBlock(h) => chain.iter().find(|b| b.block_hash() == *h).cloned(),
                    _ => None,
                })
                .map(NetworkMessage::Block)
                .collect(),
            NetworkMessage::Ping(n) => vec![NetworkMessage::Pong(n)],
            _ => vec![],
        };
        for reply in replies {
            if w.write_all(&send(reply)).await.is_err() {
                return;
            }
        }
    }
}

#[test]
fn megarpc_syncs_a_chain_from_a_peer() {
    let (a, b) = (script(1), script(2));
    let mut chain = vec![regtest_genesis()];
    let mut model = Model::default();
    for height in 1..=120u32 {
        let txs = if height == 110 {
            vec![spend(&[OutPoint { txid: chain[1].txdata[0].compute_txid(), vout: 0 }], vec![out(b.clone(), SUBSIDY)])]
        } else {
            vec![]
        };
        let block = mine(&chain.last().unwrap().header, height, 0, vec![out(a.clone(), SUBSIDY)], txs);
        model.apply(&block, u64::from(height));
        chain.push(block);
    }
    let tip = B256::from(chain.last().unwrap().block_hash().to_byte_array());
    let chain = Arc::new(chain);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let chain = chain.clone();
        rt.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, chain.clone()));
            }
        });
    }

    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(
        Kernel::open(&KernelSettings {
            network: Network::Regtest,
            datadir: dir.path().join("node"),
            prune_bytes: 550 << 20,
            dbcache_bytes: 16 << 20,
            worker_threads: 0,
        })
        .unwrap(),
    );
    let store = Arc::new(
        HoldingsStore::open(dir.path().join("store"), ChainId::BITCOIN_REGTEST, 8, Duration::from_secs(30 * 86_400))
            .unwrap(),
    );
    let follower = Follower::new(
        HoldingsPipeline::new(HoldingsConfig::new(ChainId::BITCOIN_REGTEST), store.clone()),
        kernel.clone(),
        dir.path().join("scratch"),
    );
    follower.start().unwrap();
    let p2p = P2p::start(
        kernel.clone(),
        P2pSettings {
            max_peers: 2,
            listen: None,
            max_inbound: 0,
            discovery: false,
            bootnodes: vec![addr],
            user_agent: "/test/".to_owned(),
            datadir: Some(dir.path().join("node")),
        },
    )
    .unwrap();

    let started = Instant::now();
    loop {
        follower.step().unwrap();
        let head = store.sync_state().unwrap().unwrap();
        if head.last_hash == tip {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "synced to {} of 120: {:?}",
            head.last_block,
            p2p.status()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(kernel.tip(), (120, tip));
    let status = p2p.status();
    assert_eq!(status.peers, 1);
    assert_eq!(status.best_header, 120);
    for s in [&a, &b] {
        let balance = store.balance(&AccountId::new(s.to_bytes()), &AssetId::Native).unwrap();
        assert_eq!(balance, U256::from(model.balance(s)));
    }
    p2p.shutdown();
}

/// `block` with its time set to `time`, mined again.
fn retime(mut block: Block, time: u32) -> Block {
    block.header.time = time;
    block.header.nonce = 0;
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce += 1;
    }
    block
}

/// A regtest chain of `blocks` past genesis, a minute apart and ending three hours ago (recent
/// enough that the node leaves its initial download).
fn recent_chain(blocks: u32) -> Vec<Block> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as u32;
    let mut chain = vec![regtest_genesis()];
    for height in 1..=blocks {
        // Regtest halves its subsidy every 150 blocks.
        let block =
            mine(&chain.last().unwrap().header, height, 0, vec![out(script(1), SUBSIDY >> (height / 150))], vec![]);
        chain.push(retime(block, now - 3 * 3600 - (blocks - height) * 60));
    }
    chain
}

/// A peer's side of a connection to the node, over either transport.
#[allow(clippy::large_enum_variant)]
enum Client {
    V1(BufReader<tokio::net::tcp::OwnedReadHalf>, tokio::net::tcp::OwnedWriteHalf),
    V2(
        bip324::futures::ProtocolReader<BufReader<tokio::net::tcp::OwnedReadHalf>>,
        bip324::futures::ProtocolWriter<tokio::net::tcp::OwnedWriteHalf>,
    ),
}

impl Client {
    async fn connect(addr: std::net::SocketAddr, v2: bool, height: i32) -> Client {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut client = if v2 {
            let protocol =
                bip324::futures::Protocol::new(MAGIC, bip324::Role::Initiator, None, None, BufReader::new(r), w)
                    .await
                    .unwrap();
            let (r, w) = protocol.into_split();
            Client::V2(r, w)
        } else {
            Client::V1(BufReader::new(r), w)
        };
        let me = Address::new(&"127.0.0.1:0".parse().unwrap(), ServiceFlags::NONE);
        client
            .send(NetworkMessage::Version(VersionMessage {
                version: 70016,
                services: ServiceFlags::NETWORK | ServiceFlags::WITNESS,
                timestamp: 0,
                receiver: me.clone(),
                sender: me,
                nonce: 99,
                user_agent: "/test-client/".to_owned(),
                start_height: height,
                relay: false,
            }))
            .await;
        let Some(Message::Other(NetworkMessage::Version(theirs))) = client.read().await else { panic!("no version") };
        assert!(theirs.services.has(ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS));
        assert!(!theirs.services.has(ServiceFlags::NETWORK), "a pruned node doesn't claim every block");
        assert!(theirs.services.has(ServiceFlags::P2P_V2));
        assert!(matches!(client.read().await, Some(Message::Other(NetworkMessage::SendAddrV2))));
        assert!(matches!(client.read().await, Some(Message::Other(NetworkMessage::Verack))));
        client.send(NetworkMessage::Verack).await;
        assert!(matches!(client.read().await, Some(Message::Other(NetworkMessage::SendHeaders))));
        // As Core: willing to send version 2 compact blocks, not asking for them (BIP-152).
        let Some(Message::Other(NetworkMessage::SendCmpct(c))) = client.read().await else { panic!("no sendcmpct") };
        assert!(!c.send_compact && c.version == 2);
        // New blocks as headers, please (BIP-130).
        client.send(NetworkMessage::SendHeaders).await;
        client
    }

    async fn send(&mut self, m: NetworkMessage) {
        match self {
            Client::V1(_, w) => w.write_all(&message::v1_frame(MAGIC, &m)).await.unwrap(),
            Client::V2(_, w) => w.write(&bip324::io::Payload::genuine(message::v2_contents(&m))).await.unwrap(),
        }
    }

    /// The next message other than a ping (or `None` once the node closes the connection).
    async fn read(&mut self) -> Option<Message> {
        loop {
            let m = tokio::time::timeout(Duration::from_secs(20), async {
                match self {
                    Client::V1(r, _) => read(r).await,
                    Client::V2(r, _) => loop {
                        let packet = r.read().await.ok()?;
                        if !matches!(packet.packet_type(), bip324::PacketType::Decoy) {
                            break message::v2_decode(packet.contents()).ok();
                        }
                    },
                }
            })
            .await
            .expect("the node answered");
            match m {
                Some(Message::Other(NetworkMessage::Ping(_) | NetworkMessage::Pong(_))) => continue,
                other => return other,
            }
        }
    }
}

#[test]
fn megarpc_serves_the_peers_that_connect_to_it() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "off".into()))
        .with_test_writer()
        .try_init();
    let chain = Arc::new(recent_chain(300));
    let hash = |h: usize| chain[h].block_hash();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let peer = listener.local_addr().unwrap();
    {
        let chain = chain.clone();
        rt.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, chain.clone()));
            }
        });
    }
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(
        Kernel::open(&KernelSettings {
            network: Network::Regtest,
            datadir: dir.path().join("node"),
            prune_bytes: 550 << 20,
            dbcache_bytes: 16 << 20,
            worker_threads: 0,
        })
        .unwrap(),
    );
    let p2p = P2p::start(
        kernel.clone(),
        P2pSettings {
            max_peers: 1,
            listen: Some("127.0.0.1:0".parse().unwrap()),
            max_inbound: 2,
            discovery: false,
            bootnodes: vec![peer],
            user_agent: "/test/".to_owned(),
            datadir: Some(dir.path().join("node")),
        },
    )
    .unwrap();
    let node = p2p.listening_on().expect("listening");
    let started = Instant::now();
    while kernel.tip().0 < 300 || !kernel.events.synced() {
        assert!(started.elapsed() < Duration::from_secs(60), "synced to {:?}: {:?}", kernel.tip(), p2p.status());
        std::thread::sleep(Duration::from_millis(50));
    }

    rt.block_on(async {
        let mut v1 = Client::connect(node, false, 0).await;
        let mut v2 = Client::connect(node, true, 300).await;

        // Headers past the locator's fork point, up to the one asked to stop at.
        v1.send(NetworkMessage::GetHeaders(GetHeadersMessage::new(vec![hash(0)], BlockHash::all_zeros()))).await;
        let Some(Message::Other(NetworkMessage::Headers(headers))) = v1.read().await else { panic!("no headers") };
        assert_eq!(headers, chain[1..].iter().map(|b| b.header).collect::<Vec<_>>());
        v2.send(NetworkMessage::GetHeaders(GetHeadersMessage::new(vec![hash(290), hash(100)], hash(295)))).await;
        let Some(Message::Other(NetworkMessage::Headers(headers))) = v2.read().await else { panic!("no headers") };
        assert_eq!(headers, chain[291..=295].iter().map(|b| b.header).collect::<Vec<_>>());

        // Recent blocks, as stored or without witnesses; transactions aren't kept.
        let missing = Inventory::Transaction(bitcoin::Txid::all_zeros());
        v1.send(NetworkMessage::GetData(vec![
            Inventory::WitnessBlock(hash(300)),
            Inventory::Block(hash(250)),
            missing,
        ]))
        .await;
        for h in [300, 250] {
            let Some(Message::Block(raw)) = v1.read().await else { panic!("no block {h}") };
            assert_eq!(raw, bitcoin::consensus::serialize(&chain[h]));
        }
        assert!(matches!(v1.read().await, Some(Message::Other(NetworkMessage::NotFound(n))) if n == vec![missing]));

        // getblocks stops short of what a pruned node may not keep for another hour.
        v2.send(NetworkMessage::GetBlocks(GetBlocksMessage::new(vec![hash(0)], BlockHash::all_zeros()))).await;
        v2.send(NetworkMessage::GetBlocks(GetBlocksMessage::new(vec![hash(280)], BlockHash::all_zeros()))).await;
        let Some(Message::Other(NetworkMessage::Inv(inv))) = v2.read().await else { panic!("no inv") };
        assert_eq!(inv, (281..=300).map(|h| Inventory::Block(hash(h))).collect::<Vec<_>>());

        // Both inbound slots are taken, and the two are protected from eviction: a third is refused.
        let mut third = TcpStream::connect(node).await.unwrap();
        let mut buf = [0u8; 1];
        let refused = tokio::time::timeout(Duration::from_secs(20), third.read(&mut buf)).await.expect("refused");
        assert!(matches!(refused, Ok(0) | Err(_)));

        // A block older than a pruned node serves ends the connection.
        v1.send(NetworkMessage::GetData(vec![Inventory::WitnessBlock(hash(5))])).await;
        assert!(v1.read().await.is_none());

        // Compact blocks (BIP-152): one of the last six, near the present, as a compact block (here
        // the coinbase alone, prefilled); an older one in full, with witnesses.
        v2.send(NetworkMessage::GetData(vec![Inventory::CompactBlock(hash(298)), Inventory::CompactBlock(hash(250))]))
            .await;
        let Some(Message::Other(NetworkMessage::CmpctBlock(c))) = v2.read().await else { panic!("no cmpctblock") };
        assert_eq!(c.compact_block.header, chain[298].header);
        assert!(c.compact_block.short_ids.is_empty());
        assert_eq!(c.compact_block.prefilled_txs.len(), 1);
        assert_eq!(c.compact_block.prefilled_txs[0].tx, chain[298].txdata[0]);
        let Some(Message::Block(raw)) = v2.read().await else { panic!("no block 250") };
        assert_eq!(raw, bitcoin::consensus::serialize(&chain[250]));

        // A third peer, in the slot the first left, chooses the node as a high-bandwidth peer.
        let mut hb = Client::connect(node, false, 300).await;
        hb.send(NetworkMessage::SendCmpct(bitcoin::p2p::message_compact_blocks::SendCmpct {
            send_compact: true,
            version: 2,
        }))
        .await;
        // (a ping's pong, so the node has read the sendcmpct before the block arrives)
        hb.send(NetworkMessage::Ping(7)).await;
        let started = Instant::now();
        while p2p.status().inbound < 2 {
            assert!(started.elapsed() < Duration::from_secs(20));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;

        // A new block, with transactions spending early coinbases, is announced as a header to the
        // peer that asked for headers, and as a compact block to the high-bandwidth one.
        let spends: Vec<_> = (1..=4)
            .map(|h| spend(&[OutPoint { txid: chain[h].txdata[0].compute_txid(), vout: 0 }], vec![out(script(3), SUBSIDY - 1_000)]))
            .collect();
        let next = mine(&chain[300].header, 301, 0, vec![out(script(2), SUBSIDY >> 2)], spends);
        let next = retime(next, chain[300].header.time + 60);
        let next_header = next.header;
        let process = |block: Block| {
            let kernel = kernel.clone();
            tokio::task::spawn_blocking(move || kernel.process_block(&bitcoin::consensus::serialize(&block)).unwrap())
        };
        let processed = process(next.clone()).await.unwrap();
        assert!(matches!(processed, Processed::New), "{processed:?}");
        let announced = loop {
            match v2.read().await {
                Some(Message::Other(NetworkMessage::Headers(h))) => break h,
                Some(_) => continue,
                None => panic!("closed"),
            }
        };
        assert_eq!(announced, vec![next_header]);
        let compact = loop {
            match hb.read().await {
                Some(Message::Other(NetworkMessage::CmpctBlock(c))) => break c.compact_block,
                Some(_) => continue,
                None => panic!("closed"),
            }
        };
        assert_eq!(compact.header, next_header);
        // Each transaction but the coinbase by its short id, of its wtxid under the block's keys.
        let keys = bitcoin::bip152::ShortId::calculate_siphash_keys(&next_header, compact.nonce);
        let expected: Vec<_> = next.txdata[1..]
            .iter()
            .map(|tx| bitcoin::bip152::ShortId::with_siphash_keys(&tx.compute_wtxid().to_raw_hash(), keys))
            .collect();
        assert_eq!(compact.short_ids, expected);
        assert_eq!(compact.prefilled_txs.len(), 1);

        // The transactions a peer couldn't rebuild it with (BIP-152's getblocktxn).
        let request = |indexes: Vec<u64>| {
            NetworkMessage::GetBlockTxn(bitcoin::p2p::message_compact_blocks::GetBlockTxn {
                txs_request: bitcoin::bip152::BlockTransactionsRequest { block_hash: next.block_hash(), indexes },
            })
        };
        hb.send(request(vec![1, 3])).await;
        let b = loop {
            match hb.read().await {
                Some(Message::Other(NetworkMessage::BlockTxn(b))) => break b,
                Some(_) => continue,
                None => panic!("closed"),
            }
        };
        assert_eq!(b.transactions.block_hash, next.block_hash());
        assert_eq!(b.transactions.transactions, vec![next.txdata[1].clone(), next.txdata[3].clone()]);

        // Stale blocks: a heavier branch from 300 takes over; block 301, validated while it was
        // on the active chain, is still served, as Core serves stale blocks for a month. A
        // block that was never connected (300's sibling, no more work than 300) is ignored.
        let side_301 = retime(mine(&chain[300].header, 301, 9, vec![out(script(4), SUBSIDY >> 2)], vec![]), next_header.time + 1);
        let side_302 = retime(mine(&side_301.header, 302, 9, vec![out(script(4), SUBSIDY >> 2)], vec![]), next_header.time + 61);
        let sibling = retime(mine(&chain[299].header, 300, 9, vec![out(script(4), SUBSIDY >> 1)], vec![]), chain[300].header.time);
        for block in [side_301.clone(), side_302.clone(), sibling.clone()] {
            process(block).await.unwrap();
        }
        assert_eq!(kernel.tip(), (302, B256::from(side_302.block_hash().to_byte_array())));
        v2.send(NetworkMessage::GetData(vec![
            Inventory::WitnessBlock(sibling.block_hash()),
            Inventory::WitnessBlock(next.block_hash()),
        ]))
        .await;
        let raw = loop {
            match v2.read().await {
                Some(Message::Block(raw)) => break raw,
                Some(_) => continue,
                None => panic!("closed"),
            }
        };
        assert_eq!(raw, bitcoin::consensus::serialize(&next), "the stale block 301, and nothing for the sibling");

        // An index past the block's end ends the connection (Core counts it misbehaviour).
        hb.send(request(vec![9])).await;
        loop {
            match hb.read().await {
                None => break,
                Some(Message::Other(NetworkMessage::BlockTxn(_))) => panic!("answered an out-of-bounds getblocktxn"),
                Some(_) => continue,
            }
        }
    });
    assert_eq!(kernel.tip().0, 302);
    assert_eq!(p2p.status().inbound, 1);
    p2p.shutdown();
}

#[test]
fn the_config_knows_each_networks_port() {
    for network in Network::ALL {
        let params = network.params();
        assert_eq!(megarpc_config::BitcoinSection::default_port(params.chain_id), params.port);
    }
}
