//! Mantle's sources for its batches before the blob era ([`megarpc_chain_mantle::da`]) against
//! local stand-ins: an indexer and an EigenDA V1 disperser serving their gRPC services, and an
//! eigenda proxy over HTTP; through kona's Mantle DA source and its EigenDA calldata reading.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;

use alloy_primitives::{B256, Bytes, Log, LogData, U256};
use kona_derive::{DataAvailabilityProvider, MantleDaRetriever, MantleDaSource, PipelineError, PipelineErrorKind};
use kona_protocol::BlockInfo;
use megarpc_chain_mantle::da::{MantleDa, proto};
use megarpc_config::MantleDaConfig;
use tonic::codegen::{BoxFuture, Context, Poll, Service, http};
use tonic::server::{NamedService, UnaryService};

/// A unary gRPC handler from a closure.
#[derive(Clone)]
struct Unary<F>(F);

impl<Req, Reply, F> UnaryService<Req> for Unary<F>
where
    F: Fn(Req) -> Result<Reply, tonic::Status> + Clone + Send + 'static,
    Req: Send + 'static,
    Reply: Send + 'static,
{
    type Response = Reply;
    type Future = BoxFuture<tonic::Response<Reply>, tonic::Status>;

    fn call(&mut self, request: tonic::Request<Req>) -> Self::Future {
        let reply = (self.0)(request.into_inner());
        Box::pin(async move { reply.map(tonic::Response::new) })
    }
}

async fn serve_unary<Req, Reply, F>(f: F, request: http::Request<tonic::body::Body>) -> http::Response<tonic::body::Body>
where
    F: Fn(Req) -> Result<Reply, tonic::Status> + Clone + Send + 'static,
    Req: prost::Message + Default + Send + 'static,
    Reply: prost::Message + Send + 'static,
{
    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::<Reply, Req>::default());
    grpc.unary(Unary(f), request).await
}

/// Mantle's DA indexer: stores by id, batches by transaction hash, and its last store.
#[derive(Clone, Default)]
struct Indexer {
    stores: Arc<HashMap<u32, Vec<u8>>>,
    batches: Arc<HashMap<String, Vec<u8>>>,
    last: u32,
}

impl NamedService for Indexer {
    const NAME: &'static str = "interfaceRetrieverServer.DataRetrieval";
}

impl Service<http::Request<tonic::body::Body>> for Indexer {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Infallible>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            Ok(match request.uri().path() {
                proto::FRAMES_AND_DATA => {
                    serve_unary(
                        move |r: proto::FramesAndDataRequest| {
                            let data = match r.value {
                                Some(proto::Value::DataStoreId(id)) => this.stores.get(&id).cloned(),
                                Some(proto::Value::DataConfirmHash(hash)) => this.batches.get(&hash).cloned(),
                                None => None,
                            };
                            Ok(proto::FramesAndDataReply { data: data.unwrap_or_default(), frames: Vec::new() })
                        },
                        request,
                    )
                    .await
                }
                proto::LAST_DATA_STORE_ID => {
                    let last = this.last;
                    serve_unary(
                        move |_: proto::LastDataStoreIdRequest| Ok(proto::LastDataStoreIdReply { data_store_id: last }),
                        request,
                    )
                    .await
                }
                _ => tonic::Status::unimplemented("no such method").into_http(),
            })
        })
    }
}

/// Padded blobs by batch header hash and index.
type Blobs = HashMap<(Vec<u8>, u32), Vec<u8>>;

/// EigenDA V1's disperser: padded blobs by batch header hash and index.
#[derive(Clone, Default)]
struct Disperser {
    blobs: Arc<Blobs>,
}

impl NamedService for Disperser {
    const NAME: &'static str = "disperser.Disperser";
}

impl Service<http::Request<tonic::body::Body>> for Disperser {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Infallible>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let blobs = self.blobs.clone();
        Box::pin(async move {
            Ok(match request.uri().path() {
                proto::RETRIEVE_BLOB => {
                    serve_unary(
                        move |r: proto::RetrieveBlobRequest| {
                            blobs
                                .get(&(r.batch_header_hash, r.blob_index))
                                .cloned()
                                .map(|data| proto::RetrieveBlobReply { data })
                                .ok_or_else(|| tonic::Status::not_found("no blob"))
                        },
                        request,
                    )
                    .await
                }
                _ => tonic::Status::unimplemented("no such method").into_http(),
            })
        })
    }
}

async fn listen() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn serve_indexer(indexer: Indexer) -> String {
    let (listener, url) = listen().await;
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(indexer)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    url
}

async fn serve_disperser(disperser: Disperser) -> String {
    let (listener, url) = listen().await;
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(disperser)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    url
}

/// An eigenda proxy: `GET /get/0x<commitment>` answered from a map (404 otherwise).
async fn serve_proxy(blobs: HashMap<String, Vec<u8>>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (listener, url) = listen().await;
    let blobs = Arc::new(blobs);
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let blobs = blobs.clone();
            tokio::spawn(async move {
                let mut buf = vec![0; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                let path = request.split_whitespace().nth(1).unwrap_or_default().to_owned();
                let body = path.strip_prefix("/get/0x").and_then(|c| blobs.get(c)).cloned();
                let head = match &body {
                    Some(b) => format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", b.len()),
                    None => "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_owned(),
                };
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body.unwrap_or_default()).await;
            });
        }
    });
    url
}

fn frames(items: &[&[u8]]) -> Vec<u8> {
    let items: Vec<Bytes> = items.iter().map(|i| Bytes::copy_from_slice(i)).collect();
    alloy_rlp::encode(&items)
}

fn retriever(config: MantleDaConfig) -> Arc<dyn MantleDaRetriever> {
    MantleDa::from_config(&config).unwrap().unwrap()
}

#[tokio::test]
async fn the_indexer_serves_stores_and_batches() {
    let indexer = Indexer {
        stores: Arc::new(HashMap::from([(9_409, frames(&[&[0, 1], &[0, 2]]))])),
        batches: Arc::new(HashMap::from([(B256::repeat_byte(5).to_string(), frames(&[&[0, 3]]))])),
        last: 9_500,
    };
    let url = serve_indexer(indexer).await;
    let r = retriever(MantleDaConfig { indexer: Some(url), ..Default::default() });
    assert_eq!(r.data_store(9_409).await.unwrap(), Some(frames(&[&[0, 1], &[0, 2]]).into()));
    // no data for a store the indexer has passed: skipped; for one past its last: not yet
    assert_eq!(r.data_store(9_410).await.unwrap(), None);
    assert!(r.data_store(9_600).await.is_err());
    assert_eq!(r.indexed_batch(B256::repeat_byte(5)).await.unwrap(), Some(frames(&[&[0, 3]]).into()));
    assert!(r.indexed_batch(B256::repeat_byte(6)).await.is_err());

    // kona's Mantle DA source, over Mantle Sepolia's confirmation of store 9,409
    let eras = kona_protocol::mantle_da::mantle_da_eras(5003).unwrap();
    let mut data = U256::from(9_410u32).to_be_bytes::<32>().to_vec();
    data.extend_from_slice(&[0; 32]);
    let confirm = Log {
        address: eras.data_layr_service_manager,
        data: LogData::new_unchecked(vec![kona_protocol::mantle_da::CONFIRM_DATA_STORE_TOPIC], data.into()),
    };
    let block = BlockInfo { number: 5_571_670, hash: B256::repeat_byte(1), ..Default::default() };
    let mut chain = kona_derive::test_utils::TestChainProvider::default();
    chain.insert_receipts(block.hash, vec![alloy_consensus::Receipt { status: true.into(), cumulative_gas_used: 0, logs: vec![confirm] }]);
    let mut source = MantleDaSource::new(chain, eras);
    source.retriever = Some(r);
    let mut out = Vec::new();
    loop {
        match source.next(&block, Default::default()).await {
            Ok(item) => out.push(item),
            Err(PipelineErrorKind::Temporary(PipelineError::Eof)) => break,
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(out, [Bytes::from_static(&[0, 1]), Bytes::from_static(&[0, 2])]);
}

#[tokio::test]
async fn eigenda_blobs_by_reference_and_by_commitment() {
    // Mantle Sepolia: by batch header hash and index from the disperser, its padding removed
    let payload = frames(&[&[0, 7, 7]]);
    let mut padded = Vec::new();
    for chunk in payload.chunks(31) {
        padded.push(0);
        padded.extend_from_slice(chunk);
    }
    let disperser = Disperser { blobs: Arc::new(HashMap::from([((vec![0xaa; 32], 3_530), padded)])) };
    // mainnet: by commitment from the proxy
    let commitment = [1u8, 0, 0, 0xf9, 2];
    let mut proxied = frames(&[&[0, 8]]);
    let proxied_len = proxied.len() as u32;
    proxied.extend_from_slice(&[0; 20]);
    let proxy = serve_proxy(HashMap::from([(alloy_primitives::hex::encode(commitment), proxied)])).await;
    let r = retriever(MantleDaConfig {
        eigenda_disperser: Some(serve_disperser(disperser).await),
        eigenda_proxy: Some(proxy),
        ..Default::default()
    });

    // a Sepolia-style reference: 0xed, CalldataFrame { frame_ref: { 1: hash, 2: index, 5: length } }
    let mut frame_ref = vec![0x0a, 32];
    frame_ref.extend_from_slice(&[0xaa; 32]);
    frame_ref.extend_from_slice(&[0x10, 0xca, 0x1b, 0x28, payload.len() as u8]);
    let mut calldata = vec![0xed, 0x12, frame_ref.len() as u8];
    calldata.extend_from_slice(&frame_ref);
    let got = kona_derive::eigenda_calldata_frames(r.as_ref(), B256::ZERO, &calldata).await.unwrap();
    assert_eq!(got, [Bytes::from_static(&[0, 7, 7])]);

    // a mainnet-style reference: { 5: length, 101: commitment }, the payload cut to its length
    let mut frame_ref = vec![0x28, proxied_len as u8, 0xaa, 0x06, commitment.len() as u8];
    frame_ref.extend_from_slice(&commitment);
    let mut calldata = vec![0xed, 0x12, frame_ref.len() as u8];
    calldata.extend_from_slice(&frame_ref);
    let got = kona_derive::eigenda_calldata_frames(r.as_ref(), B256::ZERO, &calldata).await.unwrap();
    assert_eq!(got, [Bytes::from_static(&[0, 8])]);

    // a blob neither source has
    let unknown = kona_protocol::mantle_da::FrameRef { commitment: Bytes::from_static(&[1, 2]), ..Default::default() };
    assert!(r.eigenda_blob(&unknown).await.is_err());
}
