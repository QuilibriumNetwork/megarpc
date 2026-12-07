//! JSON-RPC to an embedded node without a socket.
//!
//! Some components speak JSON-RPC to an execution client: Taiko's driver
//! calls its engine API, `taiko_`/`taikoAuth_` namespaces and `eth_` methods,
//! and reads its L1 through `eth_` methods. When the client is a node in this
//! process, [`InProcessRpc`] hands them an alloy provider whose transport
//! calls the node's own RPC module directly: the same handlers its HTTP or
//! authenticated server would run, with no listening port and no JWT.

use std::sync::Arc;
use std::task::{Context, Poll};

use alloy_json_rpc::{RequestPacket, Response, ResponsePacket, SerializedRequest};
use alloy_provider::RootProvider;
use alloy_rpc_client::RpcClient;
use alloy_transport::{TransportError, TransportErrorKind, TransportFut};
use jsonrpsee::RpcModule;

/// A node's RPC module, callable as an alloy transport.
#[derive(Clone)]
pub struct InProcessRpc {
    module: Arc<RpcModule<()>>,
}

impl std::fmt::Debug for InProcessRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InProcessRpc").field("methods", &self.module.method_names().count()).finish()
    }
}

impl InProcessRpc {
    pub fn new(module: RpcModule<()>) -> Self {
        Self { module: Arc::new(module) }
    }

    /// A provider over this module. It is not a pubsub transport: watchers
    /// poll (filters and `eth_getFilterChanges`).
    pub fn provider(&self) -> RootProvider {
        RootProvider::new(RpcClient::new(self.clone(), true))
    }

    /// Whether the module serves `method`.
    pub fn serves(&self, method: &str) -> bool {
        self.module.method(method).is_some()
    }

    /// Runs one JSON-RPC request object, returning the response object as the node wrote it.
    pub async fn raw_request(&self, request: &str) -> Result<String, String> {
        let (response, _subscription) =
            self.module.raw_json_request(request, 1).await.map_err(|e| format!("in-process request: {e}"))?;
        Ok(response.get().to_owned())
    }

    async fn call(module: &RpcModule<()>, request: SerializedRequest) -> Result<Response, TransportError> {
        let (response, _subscription) = module
            .raw_json_request(request.serialized().get(), 1)
            .await
            .map_err(|e| TransportErrorKind::custom_str(&format!("in-process request: {e}")))?;
        serde_json::from_str(response.get()).map_err(|e| TransportError::deser_err(e, response.get()))
    }
}

impl tower::Service<RequestPacket> for InProcessRpc {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: RequestPacket) -> Self::Future {
        let module = self.module.clone();
        Box::pin(async move {
            match request {
                RequestPacket::Single(request) => Ok(ResponsePacket::Single(Self::call(&module, request).await?)),
                // The module takes one request at a time; a batch is run in order.
                RequestPacket::Batch(requests) => {
                    let mut responses = Vec::with_capacity(requests.len());
                    for request in requests {
                        responses.push(Self::call(&module, request).await?);
                    }
                    Ok(ResponsePacket::Batch(responses))
                }
            }
        })
    }
}

#[async_trait::async_trait]
impl megarpc_types::NodeRpc for InProcessRpc {
    async fn raw(&self, request: &str) -> Result<String, megarpc_types::BackendError> {
        self.raw_request(request).await.map_err(megarpc_types::BackendError::Internal)
    }

    fn serves(&self, method: &str) -> bool {
        InProcessRpc::serves(self, method)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U64;
    use alloy_provider::Provider;
    use alloy_rpc_client::BatchRequest;

    use super::*;

    fn module() -> RpcModule<()> {
        let mut module = RpcModule::new(());
        module
            .register_method("eth_chainId", |_, _, _| Ok::<_, jsonrpsee::types::ErrorObjectOwned>(U64::from(167000)))
            .unwrap();
        module
            .register_method("test_add", |params, _, _| {
                let (a, b): (u64, u64) = params.parse()?;
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(a + b)
            })
            .unwrap();
        module
    }

    #[tokio::test]
    async fn calls_reach_the_module() {
        let rpc = InProcessRpc::new(module());
        let provider = rpc.provider();
        assert_eq!(provider.get_chain_id().await.unwrap(), 167000);
        let sum: u64 = provider.raw_request("test_add".into(), (2u64, 3u64)).await.unwrap();
        assert_eq!(sum, 5);
        assert!(rpc.serves("test_add") && !rpc.serves("eth_blockNumber"));
    }

    #[tokio::test]
    async fn errors_and_batches() {
        let provider = InProcessRpc::new(module()).provider();
        let error = provider.raw_request::<_, u64>("eth_blockNumber".into(), ()).await.unwrap_err();
        assert_eq!(error.as_error_resp().map(|e| e.code), Some(-32601), "{error}");
        let error = provider.raw_request::<_, u64>("test_add".into(), ("x",)).await.unwrap_err();
        assert!(error.as_error_resp().is_some(), "{error}");

        let mut batch = BatchRequest::new(provider.client());
        let a = batch.add_call::<_, u64>("test_add", &(1u64, 1u64)).unwrap();
        let b = batch.add_call::<_, U64>("eth_chainId", &()).unwrap();
        batch.send().await.unwrap();
        assert_eq!(a.await.unwrap(), 2);
        assert_eq!(b.await.unwrap(), U64::from(167000));
    }
}
