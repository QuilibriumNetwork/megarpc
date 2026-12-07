//! RPC client for interacting with L1 and L2 nodes.

use std::time::Duration;

use alethia_reth_primitives::addresses::get_treasury_address;
use alloy::transports::http::reqwest::Url;
use alloy_eips::{BlockId, eip1898::RpcBlockHash};
use alloy_primitives::{Address, B256};
use alloy_provider::{
    Provider, ProviderBuilder, RootProvider, WsConnect, fillers::FillProvider,
    utils::JoinedRecommendedFillers,
};
use bindings::{anchor::Anchor::AnchorInstance, inbox::Inbox::InboxInstance};
use reqwest::Client as ReqwestClient;
use tracing::info;

use crate::{
    SubscriptionSource,
    error::{Result, RpcClientError},
};

/// L1 provider type used by [`Client`]: recommended fillers over an HTTP/WS root provider.
pub type DefaultProvider = FillProvider<JoinedRecommendedFillers, RootProvider>;

/// Default HTTP timeout for RPC and auxiliary HTTP clients.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(12);

/// Instances of Shasta protocol contracts.
#[derive(Clone, Debug)]
pub struct ShastaProtocolInstance {
    /// Inbox contract instance on L1.
    pub inbox: InboxInstance<DefaultProvider>,
    /// Anchor contract instance on L2 (auth provider).
    pub anchor: AnchorInstance<RootProvider>,
}

/// A client for interacting with L1 and L2 providers and Shasta protocol contracts.
///
/// The client is read-only towards L1: it never signs or submits transactions, so it
/// carries no wallet. L1 transaction submission is owned by the proposer's transaction
/// manager, which keeps nonce management on a single path.
#[derive(Clone, Debug)]
pub struct Client {
    /// L2 chain ID, fetched from the L2 provider at startup.
    pub chain_id: u64,
    /// Walletless L1 provider used for contract calls and event scans.
    pub l1_provider: DefaultProvider,
    /// L2 public provider for read-only access.
    pub l2_provider: RootProvider,
    /// L2 authenticated provider for engine/anchor interactions.
    pub l2_auth_provider: RootProvider,
    /// Shasta protocol contract bundle (Inbox/Anchor).
    pub shasta: ShastaProtocolInstance,
}

/// Configuration for the `Client`.
///
/// megarpc runs the driver in-process with its execution engine, so the L2 providers are
/// supplied ready-made (in-process transports over the node's RPC and authenticated RPC
/// modules) instead of upstream's HTTP URLs and engine JWT secret.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// Source describing how to build the L1 provider used by contract calls and event scans.
    pub l1_provider_source: SubscriptionSource,
    /// L2 public provider.
    pub l2_provider: RootProvider,
    /// L2 authenticated provider (engine API and `taikoAuth_` methods).
    pub l2_auth_provider: RootProvider,
    /// L1 address of the Inbox contract.
    pub inbox_address: Address,
}

impl Client {
    /// Create a new `Client` from the given configuration.
    pub async fn new(config: ClientConfig) -> Result<Self> {
        let l1_provider = config.l1_provider_source.to_provider().await.map_err(|e| {
            RpcClientError::Connection(format!(
                "L1 provider source (l1.http or l1.ws) connection failed: {}",
                e
            ))
        })?;
        let l2_provider = config.l2_provider;
        let l2_auth_provider = config.l2_auth_provider;

        let chain_id = l2_provider.get_chain_id().await.map_err(|e| {
            RpcClientError::RpcMessage(format!("L2 RPC failed to get chain id: {}", e))
        })?;

        let inbox = InboxInstance::new(config.inbox_address, l1_provider.clone());
        let anchor = AnchorInstance::new(get_treasury_address(chain_id), l2_auth_provider.clone());

        info!(
            inbox_address = ?config.inbox_address,
            anchor_address = ?anchor.address(),
            "Shasta protocol contract addresses"
        );

        let shasta = ShastaProtocolInstance { inbox, anchor };

        Ok(Self { chain_id, l1_provider, l2_provider, l2_auth_provider, shasta })
    }

    /// Fetch the anchor block number advertised by the anchor contract at the given
    /// parent block hash.
    pub async fn shasta_anchor_block_number_by_hash(&self, block_hash: B256) -> Result<u64> {
        let block_id = BlockId::Hash(RpcBlockHash { block_hash, require_canonical: Some(false) });

        let block_state = self.shasta.anchor.getBlockState().block(block_id).call().await?;

        Ok(block_state.anchorBlockNumber.to::<u64>())
    }
}

/// Build a reqwest HTTP client with a bounded timeout.
fn reqwest_client_with_timeout() -> ReqwestClient {
    ReqwestClient::builder().timeout(DEFAULT_HTTP_TIMEOUT).build().expect("http client")
}

/// Build a [`RootProvider`] backed by a reqwest client with a bounded timeout.
pub fn connect_http_with_timeout(url: Url) -> RootProvider {
    ProviderBuilder::default().connect_reqwest(reqwest_client_with_timeout(), url)
}

/// Build a [`RootProvider`] backed by either HTTP or WebSocket transport based on URL scheme.
pub async fn connect_provider_with_timeout(url: Url) -> Result<RootProvider> {
    match url.scheme() {
        "http" | "https" => Ok(connect_http_with_timeout(url)),
        "ws" | "wss" => ProviderBuilder::default()
            .connect_ws(WsConnect::new(url.as_str()))
            .await
            .map_err(|e| RpcClientError::Connection(e.to_string())),
        scheme => Err(RpcClientError::Connection(format!("unsupported RPC scheme: {scheme}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_provider_rejects_unknown_scheme() {
        let url = Url::parse("ftp://localhost:1234").expect("invalid test URL");
        let err = connect_provider_with_timeout(url).await.unwrap_err();
        assert!(err.to_string().contains("unsupported RPC scheme"));
    }
}
