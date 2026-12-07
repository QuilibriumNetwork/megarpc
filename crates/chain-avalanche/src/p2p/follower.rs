//! Finding the C-Chain's accepted chain without being a validator. Snowman never reverts an
//! accepted block, so a block some honest validator accepted is final; the follower asks the
//! validators it is connected to for their last accepted block (`GetAcceptedFrontier`), fetches
//! the newest one's ancestors down to the oldest one reported (`GetAncestors`), and takes as
//! accepted the highest block at or below which validators holding more than `threshold` of all
//! stake have accepted (each validator's frontier, on that chain, accepts everything below it).
//!
//! Validators and their stake come from the P-Chain's API (`platform.getCurrentValidators`:
//! weight plus delegated weight), which the follower trusts as Polygon's node trusts Heimdall.

use std::collections::HashMap;
use std::sync::Arc;

use alloy_primitives::B256;
use eyre::{bail, eyre};
use serde::Deserialize;

use super::blocks::{Container, parse_container};
use super::identity::{NodeId, parse_node_id};
use super::network::{Network, REQUEST_TIMEOUT};
use super::proto::{self, Body};
use super::sync::RawBlock;

/// Why a block request failed.
#[derive(Debug)]
pub enum FetchError {
    /// The peer has no accepted block at that height (it state-synced past it, or is behind).
    NotFound,
    /// The peer doesn't serve the request (a Firewood node).
    Unsupported,
    /// The peer is rate-limiting this node.
    Throttled,
    Other(eyre::Report),
}

/// `AppError` codes: the block handler's, and avalanchego's p2p ones.
const BLOCK_NOT_FOUND: i32 = 2000;
const UNREGISTERED_HANDLER: i32 = -2;
const THROTTLED: i32 = -4;

/// Validators' stake.
#[derive(Clone, Debug, Default)]
pub struct Validators {
    pub weights: HashMap<NodeId, u64>,
    pub total: u128,
}

#[derive(Deserialize)]
struct ApiValidator {
    #[serde(rename = "nodeID")]
    node_id: String,
    weight: String,
    #[serde(rename = "delegatorWeight", default)]
    delegator_weight: Option<String>,
}

/// The primary network's current validators, from a P-Chain API.
pub async fn current_validators(client: &reqwest::Client, url: &str) -> eyre::Result<Validators> {
    #[derive(Deserialize)]
    struct Result {
        validators: Vec<ApiValidator>,
    }
    #[derive(Deserialize)]
    struct Response {
        result: Option<Result>,
        error: Option<serde_json::Value>,
    }
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "platform.getCurrentValidators", "params": {}});
    let response: Response = client.post(url).json(&body).send().await?.error_for_status()?.json().await?;
    let result = match (response.result, response.error) {
        (Some(r), _) => r,
        (None, e) => bail!("platform.getCurrentValidators: {e:?}"),
    };
    let mut validators = Validators::default();
    for v in result.validators {
        let weight: u64 = v.weight.parse()?;
        let delegated: u64 = v.delegator_weight.as_deref().unwrap_or("0").parse()?;
        let id = parse_node_id(&v.node_id)?;
        let total = weight.saturating_add(delegated);
        validators.weights.insert(id, total);
        validators.total += u128::from(total);
    }
    Ok(validators)
}

/// How many distinct frontiers (by stake) the follower fetches to find the newest.
const HEADS: usize = 24;

/// How many more Ancestors requests the follower makes to reach the oldest fetched frontier.
const MORE_ANCESTORS: usize = 8;

/// The deadline field: a duration in nanoseconds.
fn deadline() -> u64 {
    REQUEST_TIMEOUT.as_nanos() as u64
}

/// The accepted chain as the follower sees it: its newest block, and the blocks it fetched on
/// the way (oldest first).
#[derive(Clone, Debug)]
pub struct AcceptedTip {
    pub tip: Container,
    /// The stake that has accepted the tip, of all stake.
    pub weight: u128,
    pub total: u128,
    /// Blocks from just above the oldest reported frontier up to the tip.
    pub segment: Vec<Container>,
}

/// Follows the C-Chain over Avalanche's network.
#[derive(Debug)]
pub struct Follower {
    pub network: Arc<Network>,
    /// The C-Chain's blockchain id, which consensus messages carry.
    pub chain_id: B256,
    /// The stake share (of all stake) that must have accepted a block (e.g. 0.5).
    pub threshold: f64,
}

impl Follower {
    /// A container by id, from `peer`.
    async fn get(&self, peer: &super::network::Peer, id: B256) -> eyre::Result<Container> {
        let chain_id = self.chain_id.to_vec();
        let response = peer
            .request(|request_id| {
                Body::Get(proto::Get { chain_id, request_id, deadline: deadline(), container_id: id.to_vec() })
            })
            .await?;
        match response {
            Body::Put(put) => {
                let container = parse_container(&put.container)?;
                if container.id != id {
                    bail!("asked for {id}, got {} (block {})", container.id, container.block.header.inner.number);
                }
                Ok(container)
            }
            other => Err(eyre!("unexpected answer to Get: {other:?}")),
        }
    }

    /// A container by id, or `None` if `peer` answers with another (some nodes do) or not at all.
    async fn get_or_skip(&self, peer: Arc<super::network::Peer>, id: B256) -> Option<Container> {
        match self.get(&peer, id).await {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::trace!(%id, error = %format!("{e:#}"), "fetching a frontier block");
                None
            }
        }
    }

    /// Up to a few hundred of `id`'s ancestors (with it), newest first, checked to link.
    pub async fn ancestors(&self, peer: &super::network::Peer, id: B256) -> eyre::Result<Vec<Container>> {
        let chain_id = self.chain_id.to_vec();
        let response = peer
            .request(|request_id| {
                Body::GetAncestors(proto::GetAncestors {
                    chain_id,
                    request_id,
                    deadline: deadline(),
                    container_id: id.to_vec(),
                    engine_type: proto::ENGINE_TYPE_CHAIN,
                })
            })
            .await?;
        let Body::Ancestors(ancestors) = response else { bail!("unexpected answer to GetAncestors") };
        let mut out: Vec<Container> = Vec::with_capacity(ancestors.containers.len());
        for bytes in &ancestors.containers {
            let container = parse_container(bytes)?;
            let expected = out.last().map_or(id, |child| child.parent);
            if container.id != expected {
                bail!("ancestors don't link: expected {expected}, got {}", container.id);
            }
            out.push(container);
        }
        Ok(out)
    }

    /// The accepted block at `height` and up to `parents` of its ancestors (as many as the peer
    /// gives; at most 64), newest first, checked to link: the EVM block request that state sync
    /// serves.
    pub async fn blocks_by_height(
        &self,
        peer: &super::network::Peer,
        height: u64,
        parents: u32,
    ) -> Result<Vec<RawBlock>, FetchError> {
        use prost::Message as _;
        let mut app_bytes = vec![proto::EVM_BLOCK_REQUEST_HANDLER];
        proto::GetBlockRequest { height, num_parents: parents }
            .encode(&mut app_bytes)
            .map_err(|e| FetchError::Other(e.into()))?;
        let chain_id = self.chain_id.to_vec();
        let response = peer
            .request(|request_id| {
                Body::AppRequest(proto::AppRequest { chain_id, request_id, deadline: deadline(), app_bytes })
            })
            .await
            .map_err(FetchError::Other)?;
        let bytes = match response {
            Body::AppResponse(r) => r.app_bytes,
            Body::AppError(e) => {
                return Err(match e.error_code {
                    BLOCK_NOT_FOUND => FetchError::NotFound,
                    UNREGISTERED_HANDLER => FetchError::Unsupported,
                    THROTTLED => FetchError::Throttled,
                    code => FetchError::Other(eyre!("app error {code}: {}", e.error_message)),
                });
            }
            other => return Err(FetchError::Other(eyre!("unexpected answer to an app request: {other:?}"))),
        };
        let response = proto::GetBlockResponse::decode(bytes.as_slice()).map_err(|e| FetchError::Other(e.into()))?;
        let mut out: Vec<RawBlock> = Vec::with_capacity(response.blocks.len());
        for raw in response.blocks {
            let header = super::blocks::decode_header(&raw).map_err(|e| FetchError::Other(e.into()))?;
            let hash = header.hash_slow();
            let expected = height - out.len() as u64;
            if header.inner.number != expected {
                return Err(FetchError::Other(eyre!("block {expected} came back as {}", header.inner.number)));
            }
            if out.last().is_some_and(|child| child.parent_hash != hash) {
                return Err(FetchError::Other(eyre!("blocks {} and {expected} don't link", expected + 1)));
            }
            out.push(RawBlock { number: expected, hash, parent_hash: header.inner.parent_hash, bytes: raw });
        }
        Ok(out)
    }

    /// Each connected validator's accepted frontier.
    async fn frontiers(&self, validators: &Validators) -> Vec<(NodeId, B256)> {
        let peers: Vec<_> =
            self.network.peers().into_iter().filter(|p| validators.weights.contains_key(&p.node_id)).collect();
        let chain_id = self.chain_id.to_vec();
        let asks = peers.into_iter().map(|peer| {
            let chain_id = chain_id.clone();
            async move {
                let response = peer
                    .request(|request_id| {
                        Body::GetAcceptedFrontier(proto::GetAcceptedFrontier {
                            chain_id,
                            request_id,
                            deadline: deadline(),
                        })
                    })
                    .await;
                match response {
                    Ok(Body::AcceptedFrontier(f)) if f.container_id.len() == 32 => {
                        Some((peer.node_id, B256::from_slice(&f.container_id)))
                    }
                    _ => None,
                }
            }
        });
        futures::future::join_all(asks).await.into_iter().flatten().collect()
    }

    /// The accepted tip: the highest block that validators with more than the threshold of all
    /// stake have accepted. Frontiers below `floor` (the lowest block of interest) are left out,
    /// and the tip's segment starts no lower than it.
    pub async fn accepted_tip(&self, validators: &Validators, floor: u64) -> eyre::Result<Option<AcceptedTip>> {
        let frontiers = self.frontiers(validators).await;
        tracing::debug!(frontiers = frontiers.len(), "validators' accepted frontiers");
        if frontiers.is_empty() {
            return Ok(None);
        }
        // Every distinct frontier, most stake first; fetch the top ones' blocks (from a validator
        // reporting each) to find the newest.
        let mut by_id: HashMap<B256, u128> = HashMap::new();
        for (node, id) in &frontiers {
            *by_id.entry(*id).or_default() += u128::from(validators.weights[node]);
        }
        let mut ids: Vec<(B256, u128)> = by_id.into_iter().collect();
        ids.sort_by_key(|(_, w)| std::cmp::Reverse(*w));
        let peer_of = |id: &B256| frontiers.iter().find(|(_, f)| f == id).and_then(|(n, _)| self.network.peer(n));
        let mut fetches = Vec::new();
        for (id, _) in ids.iter().take(HEADS) {
            if let Some(peer) = peer_of(id) {
                fetches.push(self.get_or_skip(peer, *id));
            }
        }
        let heads: Vec<Container> = futures::future::join_all(fetches).await.into_iter().flatten().collect();
        tracing::debug!(distinct = ids.len(), fetched = heads.len(), "frontier blocks");
        let Some(newest) = heads.iter().max_by_key(|c| c.block.header.inner.number).cloned() else { return Ok(None) };
        // The chain below the newest frontier, down to the oldest fetched one (an Ancestors answer
        // stops after 50ms of lookups, so this can take a few).
        let oldest = heads.iter().map(|c| c.block.header.inner.number).min().unwrap_or_default().max(floor);
        let peer = peer_of(&newest.id).ok_or_else(|| eyre!("the newest frontier's peer left"))?;
        let mut chain = self.ancestors(&peer, newest.id).await?;
        let helpers: Vec<_> = frontiers.iter().filter_map(|(n, _)| self.network.peer(n)).take(16).collect();
        for helper in helpers.iter().cycle().take(MORE_ANCESTORS) {
            let Some(last) = chain.last() else { break };
            if last.block.header.inner.number <= oldest.max(1) {
                break;
            }
            match self.ancestors(helper, last.parent).await {
                Ok(more) if !more.is_empty() => chain.extend(more),
                _ => {}
            }
        }
        chain.retain(|c| c.block.header.inner.number >= floor);
        chain.reverse();
        let position: HashMap<B256, u64> = chain.iter().map(|c| (c.id, c.block.header.inner.number)).collect();
        // Stake accepted at or above each height (frontiers off this chain count for nothing).
        let mut accepted: Vec<(u64, u128)> = frontiers
            .iter()
            .filter_map(|(node, id)| position.get(id).map(|h| (*h, u128::from(validators.weights[node]))))
            .collect();
        accepted.sort_by_key(|(h, _)| std::cmp::Reverse(*h));
        tracing::debug!(
            chain = position.len(),
            on_chain = accepted.len(),
            newest = newest.block.header.inner.number,
            "frontiers on the chain"
        );
        let need = (validators.total as f64 * self.threshold) as u128;
        let mut weight = 0u128;
        for (height, w) in accepted {
            weight += w;
            if weight > need {
                let tip = chain.iter().find(|c| c.block.header.inner.number == height).cloned().expect("on the chain");
                let segment = chain.into_iter().filter(|c| c.block.header.inner.number <= height).collect();
                return Ok(Some(AcceptedTip { tip, weight, total: validators.total, segment }));
            }
        }
        Ok(None)
    }
}
