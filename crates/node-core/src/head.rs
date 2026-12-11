//! Following a chain's head from the configured sources and driving the
//! node's engine with it.

use std::sync::Arc;

use eyre::{bail, eyre};
use megarpc_config::{ChainConfig, ExecutionConfig, HeadSourceKind};
use megarpc_lightclient::{BeaconApi, CheckpointConfig, ConsensusSpec, Network};
use reth_node_api::{ConsensusEngineHandle, PayloadTypes};
use tokio::sync::watch;

use crate::ChainStatus;
use crate::engine::{FetchPayload, Heads, drive, select_heads};
use crate::rpc::JsonRpc;

/// Builds a [`FetchPayload`] from the head source's RPC endpoints.
pub type PayloadFetcher<T> = fn(JsonRpc) -> FetchPayload<<T as PayloadTypes>::ExecutionData>;

/// How a beacon-chain family's head is followed: the light client's
/// parameters, and how its blocks are fetched as engine payloads.
pub struct HeadSources<T: PayloadTypes> {
    /// The beacon chain the light client follows, if the family has one.
    pub beacon: Option<Network>,
    pub fetch: PayloadFetcher<T>,
}

/// Runs a light client and maps its verified heads to forkchoice heads: the
/// attested head, and the finalized block as both safe and finalized.
pub fn helios_heads<S: ConsensusSpec>(network: Network, exec: &ExecutionConfig) -> watch::Receiver<Option<Heads>> {
    let follower = megarpc_lightclient::follow::<S>(
        network,
        BeaconApi::new(exec.head.beacon_rpcs.clone()),
        CheckpointConfig { configured: exec.head.checkpoint, file: Some(exec.datadir.join("lightclient-checkpoint")) },
    );
    let (tx, rx) = watch::channel(None);
    let mut verified = follower.heads;
    tokio::spawn(async move {
        while verified.changed().await.is_ok() {
            let heads = verified.borrow_and_update().map(|v| Heads {
                head: v.head.hash,
                safe: v.finalized.hash,
                finalized: v.finalized.hash,
            });
            if tx.send(heads).is_err() {
                return;
            }
        }
    });
    rx
}

/// Whether a head source runs alongside the node (rather than inside it).
pub const fn is_driven(source: HeadSourceKind) -> bool {
    matches!(source, HeadSourceKind::Helios | HeadSourceKind::RpcFollow)
}

/// Follows the configured head source (and fallback) and drives the node's
/// engine with it. Blocks for new heads come from `execution.head.rpcs`
/// when set (checked against their hashes by the engine), otherwise from
/// the node's peers. Does nothing for sources inside the node.
pub fn drive_head<T: PayloadTypes, S: ConsensusSpec>(
    chain: &ChainConfig,
    exec: &ExecutionConfig,
    status: &Arc<ChainStatus>,
    engine: ConsensusEngineHandle<T>,
    sources: HeadSources<T>,
) -> eyre::Result<()> {
    if !is_driven(exec.head.source) {
        return Ok(());
    }
    if exec.head.fallback.is_some_and(|f| !is_driven(f)) {
        bail!("execution.head.fallback must be helios or rpc_follow");
    }
    let rpc = JsonRpc::new(exec.head.rpcs.clone());
    let source = |kind: HeadSourceKind| -> eyre::Result<watch::Receiver<Option<Heads>>> {
        Ok(match kind {
            HeadSourceKind::Helios => {
                let network = sources
                    .beacon
                    .clone()
                    .ok_or_else(|| eyre!("no beacon chain parameters for chain {}", chain.chain_id))?;
                helios_heads::<S>(network, exec)
            }
            HeadSourceKind::RpcFollow => {
                if rpc.is_empty() {
                    bail!("rpc_follow needs execution.head.rpcs");
                }
                crate::rpc::follow_rpc(rpc.clone(), chain.poll_interval())
            }
            other => bail!("{} is not a head source that runs alongside the node", other.as_str()),
        })
    };
    let primary = (exec.head.source.as_str().to_owned(), source(exec.head.source)?);
    let fallback = exec.head.fallback.map(|kind| eyre::Ok((kind.as_str().to_owned(), source(kind)?))).transpose()?;
    // Fifteen slots without a new head means the source is stuck.
    let stall_after = chain.poll_interval() * 15;
    let heads = select_heads(chain.chain_id, primary, fallback, stall_after, status.clone());
    let fetch = (!rpc.is_empty()).then(|| (sources.fetch)(rpc));
    tokio::spawn(drive(engine, heads, fetch));
    Ok(())
}
