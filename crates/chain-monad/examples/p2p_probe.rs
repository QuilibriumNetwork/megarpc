//! Joins Monad mainnet's network as a public full node with a fresh key and reports what arrives:
//! peers discovered, secondary RaptorCast groups, proposals (round, epoch, sequence number).
//!
//!   cargo run --example p2p_probe -- <public-ip> <port> <validators.toml> <forkpoint.toml> [seconds]
//!
//! The validator sets and forkpoint are Monad's published ones
//! (`bucket.monadinfra.com/validators/mainnet/validators.toml`, `.../forkpoint/mainnet/forkpoint.toml`).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use eyre::{Result, eyre};
use futures::StreamExt;
use megarpc_chain_monad::p2p::router::{self, Endpoint, MAINNET_FULL_NODE};
use monad_consensus::messages::consensus_message::ProtocolMessage;
use monad_executor::Executor;
use monad_executor_glue::{ConsensusEvent, MonadEvent, RouterCommand};
use monad_node_config::{ForkpointConfig, ValidatorsConfigType};
use monad_types::Round;

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();
    let mut args = std::env::args().skip(1);
    let usage = || eyre!("usage: p2p_probe <public-ip> <port> <validators.toml> <forkpoint.toml> [seconds]");
    let public_ip = args.next().ok_or_else(usage)?.parse()?;
    let port: u16 = args.next().ok_or_else(usage)?.parse()?;
    let validators_path = args.next().ok_or_else(usage)?;
    let forkpoint_path = args.next().ok_or_else(usage)?;
    let seconds: u64 = args.next().map(|s| s.parse()).transpose()?.unwrap_or(120);

    let mut secret: [u8; 32] = rand_secret();
    let key = monad_secp::KeyPair::from_bytes(&mut secret).map_err(|e| eyre!("{e:?}"))?;
    let endpoint = Endpoint { public_ip, port, auth_port: port + 1, record_seq: 0 };
    let config = router::node_config(MAINNET_FULL_NODE, &key, endpoint)?;
    let validators = ValidatorsConfigType::read_from_str(&std::fs::read_to_string(&validators_path)?)?;
    let forkpoint = ForkpointConfig::try_parse_bytes(&forkpoint_path, &std::fs::read(&forkpoint_path)?)
        .map_err(|e| eyre!("{e}"))?;
    let locked = validators
        .get_locked_validator_sets(&forkpoint)
        .map_err(|epoch| eyre!("validators.toml has no validator set for epoch {epoch:?}"))?;
    let qc = forkpoint.high_certificate.qc();
    let (epoch, round) = (qc.get_epoch(), qc.get_round() + Round(1));
    println!(
        "self {}  epoch {epoch:?} round {round:?}  {} locked validator sets",
        hex::encode(key.pubkey().bytes()),
        locked.len()
    );

    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async move {
        let peers_path = std::env::temp_dir().join("megarpc-monad-probe-peers");
        let mut router = router::build(config, key, &locked, epoch, round, peers_path)?;
        let start = Instant::now();
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        let mut last_round = round;
        let mut report = tokio::time::interval(Duration::from_secs(10));
        while start.elapsed() < Duration::from_secs(seconds) {
            tokio::select! {
                event = router.next() => {
                    let Some(event) = event else { break };
                    let kind = match &event {
                        MonadEvent::ConsensusEvent(ConsensusEvent::Message { sender, unverified_message }) => {
                            // A probe looks before verifying; the follower verifies first.
                            #[allow(deprecated)]
                            let message = unverified_message.get_obj_unsafe();
                            match &message.message {
                                ProtocolMessage::Proposal(p) => {
                                    let header = &p.tip.block_header;
                                    println!(
                                        "proposal round {:?} epoch {:?} seq {:?} from {}",
                                        p.proposal_round, p.proposal_epoch, header.seq_num, hex::encode(&sender.pubkey().bytes()[..6])
                                    );
                                    if p.proposal_round > last_round {
                                        last_round = p.proposal_round;
                                        router.exec(vec![RouterCommand::UpdateCurrentRound(p.proposal_epoch, p.proposal_round)]);
                                    }
                                    "proposal".to_string()
                                }
                                other => format!("consensus {}", format!("{other:?}").split(['(', ' ']).next().unwrap_or("?")),
                            }
                        }
                        other => format!("{other:?}").split(['(', ' ', '{']).next().unwrap_or("?").to_string(),
                    };
                    *kinds.entry(kind).or_default() += 1;
                }
                _ = report.tick() => {
                    println!("[{:>4}s] events {kinds:?}", start.elapsed().as_secs());
                }
            }
        }
        println!("done: {kinds:?}");
        Ok::<_, eyre::Report>(())
    })
}

fn rand_secret() -> [u8; 32] {
    use std::io::Read;
    let mut secret = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut secret)).expect("random bytes");
    secret
}
