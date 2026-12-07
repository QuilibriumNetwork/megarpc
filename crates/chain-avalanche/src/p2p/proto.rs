//! avalanchego's p2p messages (`proto/p2p/p2p.proto`, v1.15.3), the ones a follower uses.

#![allow(missing_docs)]

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Message {
    #[prost(
        oneof = "Body",
        tags = "2, 11, 12, 13, 35, 14, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 34"
    )]
    pub body: Option<Body>,
}

#[derive(Clone, PartialEq, ::prost::Oneof)]
pub enum Body {
    #[prost(bytes, tag = "2")]
    CompressedZstd(Vec<u8>),
    #[prost(message, tag = "11")]
    Ping(Ping),
    #[prost(message, tag = "12")]
    Pong(Pong),
    #[prost(message, tag = "13")]
    Handshake(Handshake),
    #[prost(message, tag = "35")]
    GetPeerList(GetPeerList),
    #[prost(message, tag = "14")]
    PeerList(PeerList),
    #[prost(message, tag = "19")]
    GetAcceptedFrontier(GetAcceptedFrontier),
    #[prost(message, tag = "20")]
    AcceptedFrontier(AcceptedFrontier),
    #[prost(message, tag = "21")]
    GetAccepted(GetAccepted),
    #[prost(message, tag = "22")]
    Accepted(Accepted),
    #[prost(message, tag = "23")]
    GetAncestors(GetAncestors),
    #[prost(message, tag = "24")]
    Ancestors(Ancestors),
    #[prost(message, tag = "25")]
    Get(Get),
    #[prost(message, tag = "26")]
    Put(Put),
    #[prost(message, tag = "27")]
    PushQuery(PushQuery),
    #[prost(message, tag = "28")]
    PullQuery(PullQuery),
    #[prost(message, tag = "29")]
    Chits(Chits),
    #[prost(message, tag = "30")]
    AppRequest(AppRequest),
    #[prost(message, tag = "31")]
    AppResponse(AppResponse),
    #[prost(message, tag = "32")]
    AppGossip(AppGossip),
    #[prost(message, tag = "34")]
    AppError(AppError),
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Ping {
    #[prost(uint32, tag = "1")]
    pub uptime: u32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Pong {}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Handshake {
    #[prost(uint32, tag = "1")]
    pub network_id: u32,
    #[prost(uint64, tag = "2")]
    pub my_time: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub ip_addr: Vec<u8>,
    #[prost(uint32, tag = "4")]
    pub ip_port: u32,
    #[prost(uint64, tag = "5")]
    pub upgrade_time: u64,
    #[prost(uint64, tag = "6")]
    pub ip_signing_time: u64,
    #[prost(bytes = "vec", tag = "7")]
    pub ip_node_id_sig: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "8")]
    pub tracked_subnets: Vec<Vec<u8>>,
    #[prost(message, optional, tag = "9")]
    pub client: Option<Client>,
    #[prost(uint32, repeated, tag = "10")]
    pub supported_acps: Vec<u32>,
    #[prost(uint32, repeated, tag = "11")]
    pub objected_acps: Vec<u32>,
    #[prost(message, optional, tag = "12")]
    pub known_peers: Option<BloomFilter>,
    #[prost(bytes = "vec", tag = "13")]
    pub ip_bls_sig: Vec<u8>,
    #[prost(bool, tag = "14")]
    pub all_subnets: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Client {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(uint32, tag = "2")]
    pub major: u32,
    #[prost(uint32, tag = "3")]
    pub minor: u32,
    #[prost(uint32, tag = "4")]
    pub patch: u32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BloomFilter {
    #[prost(bytes = "vec", tag = "1")]
    pub filter: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub salt: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ClaimedIpPort {
    #[prost(bytes = "vec", tag = "1")]
    pub x509_certificate: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub ip_addr: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub ip_port: u32,
    #[prost(uint64, tag = "4")]
    pub timestamp: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub signature: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub tx_id: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetPeerList {
    #[prost(message, optional, tag = "1")]
    pub known_peers: Option<BloomFilter>,
    #[prost(bool, tag = "2")]
    pub all_subnets: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PeerList {
    #[prost(message, repeated, tag = "1")]
    pub claimed_ip_ports: Vec<ClaimedIpPort>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetAcceptedFrontier {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(uint64, tag = "3")]
    pub deadline: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AcceptedFrontier {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub container_id: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetAccepted {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(uint64, tag = "3")]
    pub deadline: u64,
    #[prost(bytes = "vec", repeated, tag = "4")]
    pub container_ids: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Accepted {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub container_ids: Vec<Vec<u8>>,
}

/// The engine whose containers `GetAncestors` asks for (`EngineType`).
pub const ENGINE_TYPE_CHAIN: i32 = 2;

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetAncestors {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(uint64, tag = "3")]
    pub deadline: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub container_id: Vec<u8>,
    #[prost(int32, tag = "5")]
    pub engine_type: i32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Ancestors {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub containers: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Get {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(uint64, tag = "3")]
    pub deadline: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub container_id: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Put {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub container: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PushQuery {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(uint64, tag = "3")]
    pub deadline: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub container: Vec<u8>,
    #[prost(uint64, tag = "6")]
    pub requested_height: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PullQuery {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(uint64, tag = "3")]
    pub deadline: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub container_id: Vec<u8>,
    #[prost(uint64, tag = "6")]
    pub requested_height: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Chits {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub preferred_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub accepted_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub preferred_id_at_height: Vec<u8>,
    #[prost(uint64, tag = "6")]
    pub accepted_height: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AppRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(uint64, tag = "3")]
    pub deadline: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub app_bytes: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AppResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub app_bytes: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AppGossip {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub app_bytes: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AppError {
    #[prost(bytes = "vec", tag = "1")]
    pub chain_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub request_id: u32,
    #[prost(sint32, tag = "3")]
    pub error_code: i32,
    #[prost(string, tag = "4")]
    pub error_message: String,
}

/// The EVM block request (`proto/sync/sync.proto`), an app request to handler
/// [`EVM_BLOCK_REQUEST_HANDLER`]: the accepted block at `height` and up to `num_parents` (at most
/// 64) of its ancestors.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetBlockRequest {
    #[prost(uint64, tag = "1")]
    pub height: u64,
    #[prost(uint32, tag = "2")]
    pub num_parents: u32,
}

/// The blocks, RLP-encoded, newest first.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetBlockResponse {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub blocks: Vec<Vec<u8>>,
}

/// `p2p.EVMBlockRequestHandlerID`: an app request's bytes start with it as a uvarint.
pub const EVM_BLOCK_REQUEST_HANDLER: u8 = 6;
