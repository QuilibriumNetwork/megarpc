//! Where Mantle's batches before its blob era are read from (`execution.l1.mantle_da`; see
//! [`kona_protocol::mantle_da`] for the eras), ported from mantle-v2 v1.1.1's op-node
//! (`rollup/da/datastore.go`, `op-service/eigenda`, MIT) and EigenDA v0.6.1's disperser API
//! (`api/proto/disperser/disperser.proto`, MIT):
//!
//! - **Mantle's DA indexer** (gRPC `interfaceRetrieverServer.DataRetrieval`, over TLS): a Mantle
//!   DA store's data by its id (`RetrieveFramesAndData`; no data while the indexer has confirmed a
//!   later store means the store is skipped, else that it's still syncing), and an EigenDA
//!   calldata batch's frames by its transaction hash.
//! - **DataLayr's retriever** (the same service, without TLS) with its subgraph (GraphQL
//!   `dataStore(id)` and the latest confirmed `dataStores`): a store is skipped when it isn't
//!   confirmed while a later one is, waited for while it isn't confirmed, and read once it is.
//! - **An eigenda proxy** (`GET /get/0x<commitment>`, its body the payload): the blobs mainnet's
//!   EigenDA references name by commitment.
//! - **EigenDA V1's disperser** (gRPC `disperser.Disperser/RetrieveBlob`, over TLS): the blobs
//!   Mantle Sepolia's references name by batch header hash and index, their padding removed.
//!
//! Like Mantle's op-node, nothing here checks a payload against its certificate: the sources are
//! the operator's to trust. None of them is public any more (Mantle's indexer answers only the
//! beacon API, EigenDA's dispersers no longer implement `RetrieveBlob`, Mantle's proxy and its
//! cache are private), so this serves a node with access to such an archive.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{B256, Bytes};
use eyre::{WrapErr, eyre};
use kona_derive::MantleDaRetriever;
use kona_protocol::mantle_da::FrameRef;
use megarpc_config::MantleDaConfig;
use tonic::codegen::http::uri::PathAndQuery;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};

/// The largest message the gRPC sources may send (op-node's 300 MiB).
const MAX_MESSAGE: usize = 300 * 1024 * 1024;

/// The gRPC messages (protobuf field numbers from mantle-v2 v1.1.1's `server.proto` and EigenDA
/// v0.6.1's `disperser.proto`).
pub mod proto {
    /// `FramesAndDataRequest`: a store's id, or a batch's transaction hash (`0x…`).
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct FramesAndDataRequest {
        #[prost(oneof = "Value", tags = "1, 2")]
        pub value: Option<Value>,
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        #[prost(uint32, tag = "1")]
        DataStoreId(u32),
        #[prost(string, tag = "2")]
        DataConfirmHash(String),
    }

    /// `FramesAndDataReply`: the frame data (an RLP list), and the store's frames.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct FramesAndDataReply {
        #[prost(bytes = "vec", tag = "1")]
        pub data: Vec<u8>,
        #[prost(bytes = "vec", repeated, tag = "2")]
        pub frames: Vec<Vec<u8>>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct LastDataStoreIdRequest {}

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct LastDataStoreIdReply {
        #[prost(uint32, tag = "1")]
        pub data_store_id: u32,
    }

    /// EigenDA V1's `RetrieveBlobRequest`.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct RetrieveBlobRequest {
        #[prost(bytes = "vec", tag = "1")]
        pub batch_header_hash: Vec<u8>,
        #[prost(uint32, tag = "2")]
        pub blob_index: u32,
    }

    /// EigenDA V1's `RetrieveBlobReply`: the blob's padded data.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct RetrieveBlobReply {
        #[prost(bytes = "vec", tag = "1")]
        pub data: Vec<u8>,
    }

    pub const FRAMES_AND_DATA: &str = "/interfaceRetrieverServer.DataRetrieval/RetrieveFramesAndData";
    pub const LAST_DATA_STORE_ID: &str = "/interfaceRetrieverServer.DataRetrieval/RetrieveLastConfirmDataStoreId";
    pub const RETRIEVE_BLOB: &str = "/disperser.Disperser/RetrieveBlob";
}

/// A gRPC channel to `url` (`https://` with TLS, `http://` without), connected on first use.
fn channel(url: &str) -> eyre::Result<Channel> {
    let mut endpoint = Endpoint::from_shared(url.to_owned()).wrap_err_with(|| format!("{url}: not a URL"))?;
    if url.starts_with("https://") {
        endpoint = endpoint
            .tls_config(ClientTlsConfig::new().with_webpki_roots())
            .wrap_err_with(|| format!("{url}: TLS"))?;
    }
    Ok(endpoint.connect_timeout(Duration::from_secs(20)).timeout(Duration::from_secs(120)).connect_lazy())
}

async fn unary<Req, Reply>(channel: &Channel, path: &'static str, request: Req) -> Result<Reply, String>
where
    Req: prost::Message + Send + Sync + 'static,
    Reply: prost::Message + Default + Send + Sync + 'static,
{
    let mut grpc = tonic::client::Grpc::new(channel.clone()).max_decoding_message_size(MAX_MESSAGE);
    grpc.ready().await.map_err(|e| format!("{path}: {e}"))?;
    let codec = tonic_prost::ProstCodec::<Req, Reply>::default();
    grpc.unary(tonic::Request::new(request), PathAndQuery::from_static(path), codec)
        .await
        .map(tonic::Response::into_inner)
        .map_err(|e| format!("{path}: {e}"))
}

/// DataLayr's retriever and its subgraph.
#[derive(Debug, Clone)]
struct DataLayr {
    retriever: Channel,
    graph: String,
}

/// Mantle's sources for its batches before its blob era.
#[derive(Debug, Clone)]
pub struct MantleDa {
    indexer: Option<Channel>,
    datalayr: Option<DataLayr>,
    eigenda_proxy: Option<String>,
    eigenda_disperser: Option<Channel>,
    http: reqwest::Client,
}

impl MantleDa {
    /// The sources `config` names, `None` when it names none.
    pub fn from_config(config: &MantleDaConfig) -> eyre::Result<Option<Arc<dyn MantleDaRetriever>>> {
        let MantleDaConfig { indexer, datalayr_retriever, datalayr_graph, eigenda_proxy, eigenda_disperser } = config;
        let datalayr = match (datalayr_retriever, datalayr_graph) {
            (Some(retriever), Some(graph)) => Some(DataLayr { retriever: channel(retriever)?, graph: graph.clone() }),
            (None, None) => None,
            _ => return Err(eyre!("execution.l1.mantle_da: datalayr_retriever and datalayr_graph go together")),
        };
        if indexer.is_none() && datalayr.is_none() && eigenda_proxy.is_none() && eigenda_disperser.is_none() {
            return Ok(None);
        }
        Ok(Some(Arc::new(Self {
            indexer: indexer.as_deref().map(channel).transpose()?,
            datalayr,
            eigenda_proxy: eigenda_proxy.as_ref().map(|p| p.trim_end_matches('/').to_owned()),
            eigenda_disperser: eigenda_disperser.as_deref().map(channel).transpose()?,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(120))
                .build()
                .map_err(|e| eyre!("an HTTP client: {e}"))?,
        })))
    }

    /// DataLayr's subgraph: the store's confirmation and number, and the latest confirmed store's.
    async fn graph(&self, graph: &str, id: u32) -> Result<(bool, u32), String> {
        let query = serde_json::json!({
            "query": "query($id: ID!) { dataStore(id: $id) { storeNumber confirmed } \
                      dataStores(first: 1, orderBy: storeNumber, orderDirection: desc, where: {confirmed: true}) { storeNumber } }",
            "variables": { "id": id.to_string() },
        });
        let reply: serde_json::Value = self
            .http
            .post(graph)
            .json(&query)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| format!("DataLayr's subgraph: {e}"))?
            .json()
            .await
            .map_err(|e| format!("DataLayr's subgraph: {e}"))?;
        let number = |v: &serde_json::Value| -> Option<u32> {
            match v {
                serde_json::Value::String(s) => s.parse().ok(),
                v => v.as_u64().and_then(|n| u32::try_from(n).ok()),
            }
        };
        let store = &reply["data"]["dataStore"];
        let confirmed = store["confirmed"].as_bool().ok_or_else(|| format!("DataLayr's subgraph has no store {id}: {reply}"))?;
        let latest = reply["data"]["dataStores"][0]["storeNumber"].clone();
        let latest = number(&latest).ok_or_else(|| format!("DataLayr's subgraph has no confirmed store: {reply}"))?;
        Ok((confirmed, latest))
    }
}

#[async_trait::async_trait]
impl MantleDaRetriever for MantleDa {
    async fn data_store(&self, id: u32) -> Result<Option<Bytes>, String> {
        if let Some(indexer) = &self.indexer {
            let request = proto::FramesAndDataRequest { value: Some(proto::Value::DataStoreId(id)) };
            let reply: proto::FramesAndDataReply = unary(indexer, proto::FRAMES_AND_DATA, request).await?;
            if !reply.data.is_empty() {
                return Ok(Some(reply.data.into()));
            }
            let last: proto::LastDataStoreIdReply =
                unary(indexer, proto::LAST_DATA_STORE_ID, proto::LastDataStoreIdRequest {}).await?;
            return if id < last.data_store_id {
                // a store the indexer passed over: op-node skips it
                Ok(None)
            } else {
                Err(format!("Mantle's DA indexer has no data for store {id} yet (its last is {})", last.data_store_id))
            };
        }
        if let Some(datalayr) = &self.datalayr {
            let (confirmed, latest) = self.graph(&datalayr.graph, id).await?;
            if !confirmed {
                return if id < latest {
                    Ok(None)
                } else {
                    Err(format!("Mantle DA store {id} isn't confirmed yet"))
                };
            }
            let request = proto::FramesAndDataRequest { value: Some(proto::Value::DataStoreId(id)) };
            let reply: proto::FramesAndDataReply = unary(&datalayr.retriever, proto::FRAMES_AND_DATA, request).await?;
            return if reply.data.is_empty() {
                Err(format!("DataLayr's retriever has no data for store {id}"))
            } else {
                Ok(Some(reply.data.into()))
            };
        }
        Err(format!("Mantle DA store {id}: execution.l1.mantle_da names no indexer or DataLayr retriever"))
    }

    async fn indexed_batch(&self, tx_hash: B256) -> Result<Option<Bytes>, String> {
        let Some(indexer) = &self.indexer else { return Ok(None) };
        let request = proto::FramesAndDataRequest { value: Some(proto::Value::DataConfirmHash(tx_hash.to_string())) };
        let reply: proto::FramesAndDataReply = unary(indexer, proto::FRAMES_AND_DATA, request).await?;
        if reply.data.is_empty() {
            return Err(format!("Mantle's DA indexer has no data for batch {tx_hash} yet"));
        }
        Ok(Some(reply.data.into()))
    }

    async fn eigenda_blob(&self, frame_ref: &FrameRef) -> Result<Bytes, String> {
        if !frame_ref.commitment.is_empty() {
            let proxy = self
                .eigenda_proxy
                .as_deref()
                .ok_or("an EigenDA reference by commitment: execution.l1.mantle_da names no eigenda_proxy")?;
            let url = format!("{proxy}/get/0x{}", alloy_primitives::hex::encode(&frame_ref.commitment));
            let response = self.http.get(&url).send().await.map_err(|e| format!("the eigenda proxy: {e}"))?;
            let status = response.status();
            if !status.is_success() {
                return Err(format!("the eigenda proxy answered {status} for a blob"));
            }
            return response.bytes().await.map(Bytes::from).map_err(|e| format!("the eigenda proxy: {e}"));
        }
        let disperser = self
            .eigenda_disperser
            .as_ref()
            .ok_or("an EigenDA reference by batch header hash: execution.l1.mantle_da names no eigenda_disperser")?;
        let request = proto::RetrieveBlobRequest {
            batch_header_hash: frame_ref.batch_header_hash.to_vec(),
            blob_index: frame_ref.blob_index,
        };
        let reply: proto::RetrieveBlobReply = unary(disperser, proto::RETRIEVE_BLOB, request).await?;
        Ok(kona_protocol::mantle_da::eigenda_v1_payload(&reply.data).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    /// The messages' wire format: `FramesAndDataRequest` by id (field 1, varint) and by hash
    /// (field 2, string), `RetrieveBlobRequest` (fields 1 and 2).
    #[test]
    fn requests_encode_as_the_services_read_them() {
        let by_id = proto::FramesAndDataRequest { value: Some(proto::Value::DataStoreId(9_409)) };
        assert_eq!(by_id.encode_to_vec(), [0x08, 0xc1, 0x49]);
        let by_hash = proto::FramesAndDataRequest { value: Some(proto::Value::DataConfirmHash("0xab".into())) };
        assert_eq!(by_hash.encode_to_vec(), [0x12, 4, b'0', b'x', b'a', b'b']);
        let blob = proto::RetrieveBlobRequest { batch_header_hash: vec![7; 2], blob_index: 3_530 };
        assert_eq!(blob.encode_to_vec(), [0x0a, 2, 7, 7, 0x10, 0xca, 0x1b]);
        let reply = proto::FramesAndDataReply::decode(&[0x0a, 2, 0xc1, 0x80][..]).unwrap();
        assert_eq!(reply.data, [0xc1, 0x80]);
    }

    #[test]
    fn a_config_without_sources_has_none() {
        assert!(MantleDa::from_config(&MantleDaConfig::default()).unwrap().is_none());
        let half = MantleDaConfig { datalayr_retriever: Some("http://127.0.0.1:1".into()), ..Default::default() };
        assert!(MantleDa::from_config(&half).is_err());
    }
}
