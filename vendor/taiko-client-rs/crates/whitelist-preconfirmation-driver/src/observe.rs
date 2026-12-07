//! Listening to the preconfirmation network without an execution engine (megarpc addition).
//!
//! Joins the network exactly as the runner does (the same operator set, swarm, discovery and
//! gossip validation) but, instead of importing blocks, reports each preconfirmation the
//! network accepted. megarpc uses it to check a live network's connectivity, message
//! decoding and signer validation without a synced node.

use alloy_primitives::{Address, B256};
use tokio::{sync::mpsc, task::JoinHandle};

use crate::{
    Result,
    codec::{block_signing_hash, recover_signer},
    network::{NetworkConfig, NetworkEvent, WhitelistNetwork},
    operator_set::OperatorSetPoller,
};
use rpc::client::DefaultProvider;

/// A preconfirmation block the network accepted.
#[derive(Clone, Debug)]
pub struct ObservedPreconf {
    /// Gossip topic kind: `preconfBlocks` or `responsePreconfBlocks`.
    pub topic: &'static str,
    /// Peer the message came from.
    pub from: String,
    /// Block number.
    pub block_number: u64,
    /// Block hash the sequencer signed.
    pub block_hash: B256,
    /// Parent block hash.
    pub parent_hash: B256,
    /// Block timestamp (seconds).
    pub timestamp: u64,
    /// Number of transactions in the block.
    pub transactions: usize,
    /// Whether the sequencer marked this its last block of the epoch.
    pub end_of_sequencing: bool,
    /// The sequencer whose signature the message carries, when it recovers.
    pub signer: Option<Address>,
}

/// Joins the preconfirmation network of `chain_id` and streams the preconfirmations it
/// accepts. The returned handle runs the network until it fails.
pub async fn observe(
    chain_id: u64,
    p2p: NetworkConfig,
    whitelist_address: Address,
    l1_provider: DefaultProvider,
) -> Result<(String, mpsc::Receiver<ObservedPreconf>, JoinHandle<Result<()>>)> {
    let poller = OperatorSetPoller::new(whitelist_address, l1_provider).await?;
    let operator_set = poller.shared_set();
    tokio::spawn(poller.run_refresh_loop());
    let WhitelistNetwork { peer_id, mut event_rx, command_tx, handle } =
        WhitelistNetwork::spawn(chain_id, p2p, operator_set)?;
    let (tx, rx) = mpsc::channel(256);
    tokio::spawn(async move {
        // Keep the command channel open: the swarm stops when it closes.
        let _command_tx = command_tx;
        while let Some(event) = event_rx.recv().await {
            let observed = match event {
                NetworkEvent::UnsafePayload { from, payload } => {
                    let prehash = block_signing_hash(chain_id, &payload.payload_bytes);
                    let signer = recover_signer(prehash, &payload.wire_signature).ok();
                    observed("preconfBlocks", from.to_string(), &payload.envelope, signer)
                }
                NetworkEvent::UnsafeResponse { from, envelope } => {
                    let signer = envelope.signature.and_then(|signature| {
                        let prehash = block_signing_hash(
                            chain_id,
                            envelope.execution_payload.block_hash.as_slice(),
                        );
                        recover_signer(prehash, &signature).ok()
                    });
                    observed("responsePreconfBlocks", from.to_string(), &envelope, signer)
                }
                NetworkEvent::UnsafeRequest { .. }
                | NetworkEvent::EndOfSequencingRequest { .. } => {
                    continue;
                }
            };
            if tx.send(observed).await.is_err() {
                return;
            }
        }
    });
    Ok((peer_id.to_string(), rx, handle))
}

/// Summarise an accepted envelope.
fn observed(
    topic: &'static str,
    from: String,
    envelope: &crate::codec::WhitelistExecutionPayloadEnvelope,
    signer: Option<Address>,
) -> ObservedPreconf {
    let payload = &envelope.execution_payload;
    ObservedPreconf {
        topic,
        from,
        block_number: payload.block_number,
        block_hash: payload.block_hash,
        parent_hash: payload.parent_hash,
        timestamp: payload.timestamp,
        transactions: payload.transactions.len(),
        end_of_sequencing: envelope.end_of_sequencing.unwrap_or(false),
        signer,
    }
}
