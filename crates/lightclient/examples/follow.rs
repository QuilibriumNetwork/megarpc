//! Follows a beacon chain with the light client and prints each verified
//! head.
//!
//!   cargo run -p megarpc-lightclient --example follow -- <chain-id> <beacon-api> [checkpoint]
//!
//! Without a checkpoint it trusts the endpoint's current finalized block to
//! start from, which is fine for trying it out and wrong for production.

use megarpc_lightclient::{
    BeaconApi, CheckpointConfig, Follower, GnosisConsensusSpec, MainnetConsensusSpec, Network, follow,
};

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = || eyre::eyre!("usage: follow <chain-id> <beacon-api> [checkpoint]");
    let chain_id: u64 = args.next().ok_or_else(usage)?.parse()?;
    let endpoint = args.next().ok_or_else(usage)?;
    let network = Network::for_chain(chain_id).ok_or_else(|| eyre::eyre!("no beacon chain for {chain_id}"))?;
    let api = BeaconApi::new([endpoint]);
    let gnosis = matches!(chain_id, 100 | 10200);
    let checkpoint = match args.next() {
        Some(root) => root.parse()?,
        None if gnosis => api.finalized_root::<GnosisConsensusSpec>().await?,
        None => api.finalized_root::<MainnetConsensusSpec>().await?,
    };
    println!("starting from {checkpoint}");
    let config = CheckpointConfig { configured: Some(checkpoint), file: None };
    if gnosis {
        print_heads(follow::<GnosisConsensusSpec>(network, api, config)).await
    } else {
        print_heads(follow::<MainnetConsensusSpec>(network, api, config)).await
    }
}

/// Prints the first five heads, and any errors on the way.
async fn print_heads(mut follower: Follower) -> eyre::Result<()> {
    let mut errors = follower.error.clone();
    let mut heads = 0;
    while heads < 5 {
        tokio::select! {
            changed = follower.heads.changed() => {
                changed?;
                println!("{:?}", *follower.heads.borrow());
                heads += 1;
            }
            changed = errors.changed() => {
                changed?;
                if let Some(error) = &*errors.borrow() {
                    println!("error: {error}");
                }
            }
        }
    }
    Ok(())
}
